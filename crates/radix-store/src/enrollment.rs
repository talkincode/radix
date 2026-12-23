//! Enrollment binds an approved CSR to a device. The HTTPS layer verifies the
//! CSR signature and, for renewal, the TLS client identity before calling issue.
use crate::{
    Identity, OperatorAuth, OperatorCapability, Store, UserKind, operator_with_capability,
};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use sha2::{Digest, Sha256};

#[derive(Debug, PartialEq, Eq)]
pub enum EnrollmentError {
    Forbidden,
    Storage,
}

use EnrollmentError::{Forbidden, Storage};

impl From<rusqlite::Error> for EnrollmentError {
    fn from(_: rusqlite::Error) -> Self {
        Storage
    }
}

type Result<T> = std::result::Result<T, EnrollmentError>;

/// Non-secret metadata for an active one-time self-enrollment link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfEnrollmentInfo {
    pub device_id: String,
    pub display_name: Option<String>,
    pub device_type: Option<String>,
    pub owner_username: String,
    pub owner_kind: UserKind,
    pub owner_department: Option<String>,
    pub owner_expires_at: Option<i64>,
    pub vlan: u16,
    pub expires_at: i64,
}

/// The trusted signer supplies the DER leaf and its matching metadata.
pub struct IssuedCertificate {
    /// Unsigned serial magnitude without DER sign padding.
    pub serial: Vec<u8>,
    pub der: Vec<u8>,
    pub not_before: i64,
    pub not_after: i64,
}

fn require_write(count: usize) -> Result<()> {
    if count != 1 {
        return Err(Storage);
    }
    Ok(())
}

struct Invitation {
    device: String,
    user: String,
    actor: String,
    expires_at: i64,
    owner_expires_at: Option<i64>,
    recovery: bool,
    self_service: bool,
}

fn no_usable_certificates(tx: &Transaction<'_>, device: &str, user: &str) -> Result<bool> {
    tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM certificates WHERE device_id=?1 AND user_id=?2)
            AND NOT EXISTS (
                SELECT 1 FROM certificates c
                LEFT JOIN certificate_revocations r ON r.cert_id=c.id
                LEFT JOIN certificate_fingerprints f ON f.cert_id=c.id
                WHERE c.device_id=?1 AND c.user_id=?2
                  AND r.cert_id IS NULL
                  AND (f.cert_id IS NULL OR unixepoch()<=c.not_after)
            )",
        params![device, user],
        |row| row.get(0),
    )
    .map_err(Into::into)
}

fn all_certificates_expired_unrevoked(
    tx: &Transaction<'_>,
    device: &str,
    user: &str,
) -> Result<bool> {
    tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM certificates WHERE device_id=?1 AND user_id=?2)
            AND NOT EXISTS (
                SELECT 1 FROM certificates c
                JOIN certificate_revocations r ON r.cert_id=c.id
                WHERE c.device_id=?1 AND c.user_id=?2
            )
            AND NOT EXISTS (
                SELECT 1 FROM certificates c
                LEFT JOIN certificate_fingerprints f ON f.cert_id=c.id
                WHERE c.device_id=?1 AND c.user_id=?2 AND (f.cert_id IS NULL OR unixepoch()<=c.not_after)
            )",
        params![device, user],
        |row| row.get(0),
    )
    .map_err(Into::into)
}

impl Invitation {
    fn authorize(
        tx: &Transaction<'_>,
        token_hash: &[u8],
        csr_hash: &[u8; 32],
        renewal: bool,
    ) -> Result<Self> {
        tx.query_row(
            "SELECT i.device_id,i.user_id,i.actor,i.expires_at,up.expires_at,i.recovery,i.csr_hash IS NULL
             FROM enrollment_invitations i
             JOIN local_operators a ON a.id=i.actor AND a.role='admin' AND a.enabled
             JOIN devices d ON d.id=i.device_id AND d.user_id=i.user_id AND d.status='active'
             JOIN users u ON u.id=i.user_id AND u.status='active'
             LEFT JOIN user_profiles up ON up.user_id=u.id
             JOIN device_policies p ON p.device_id=i.device_id
             WHERE i.token_hash=?1 AND (i.csr_hash=?2 OR i.csr_hash IS NULL) AND i.renewal=?3
               AND (NOT ?3 OR (i.recovery=0 AND i.csr_hash IS NOT NULL))
               AND i.created_at<=unixepoch() AND unixepoch()<i.expires_at
               AND (up.expires_at IS NULL OR unixepoch()<up.expires_at)
               AND NOT EXISTS (SELECT 1 FROM certificate_issuances
                               WHERE csr_hash=?2 AND token_hash<>?1)",
            params![token_hash, csr_hash, renewal],
            |row| {
                Ok(Self {
                    device: row.get(0)?,
                    user: row.get(1)?,
                    actor: row.get(2)?,
                    expires_at: row.get(3)?,
                    owner_expires_at: row.get(4)?,
                    recovery: row.get(5)?,
                    self_service: row.get(6)?,
                })
            },
        )
        .optional()?
        .ok_or(Forbidden)
    }

    fn prior(&mut self, tx: &Transaction<'_>, peer: &Identity<'_>) -> Result<String> {
        let (id, expiry): (String, i64) = tx
            .query_row(
                "SELECT c.id,c.not_after FROM certificates c
                 JOIN certificate_fingerprints f ON f.cert_id=c.id
                 WHERE c.device_id=?1 AND c.user_id=?2 AND c.issuer_id=?3
                   AND c.serial=?4 AND f.fingerprint=?5
                   AND c.not_before<=unixepoch() AND unixepoch()<c.not_after
                   AND NOT EXISTS (SELECT 1 FROM certificate_revocations WHERE cert_id=c.id)",
                params![
                    self.device,
                    self.user,
                    peer.issuer_id,
                    peer.serial,
                    peer.fingerprint
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or(Forbidden)?;
        self.expires_at = self.expires_at.min(expiry);
        Ok(id)
    }

    fn replay(
        &self,
        tx: &Transaction<'_>,
        token_hash: &[u8],
        csr_hash: &[u8; 32],
        issuer_id: &str,
        prior: Option<&str>,
    ) -> Result<Option<Vec<u8>>> {
        // A spent invitation never falls back to signing, including when the
        // old result has expired, was revoked, used a different CSR or belongs to another issuer.
        let receipt = tx
            .query_row(
                "SELECT i.der, f.fingerprint, i.csr_hash=?7 AND i.prior_cert_id IS ?2 AND c.issuer_id=?3
                   AND c.device_id=?4 AND c.user_id=?5 AND unixepoch()<?6
                   AND c.not_before<=unixepoch() AND unixepoch()<c.not_after
                   AND NOT EXISTS (SELECT 1 FROM certificate_revocations WHERE cert_id=c.id)
                 FROM certificate_issuances i
                 JOIN certificates c ON c.id=i.cert_id
                 JOIN certificate_fingerprints f ON f.cert_id=c.id
                 WHERE i.token_hash=?1",
                params![
                    token_hash,
                    prior,
                    issuer_id,
                    self.device,
                    self.user,
                    self.expires_at,
                    csr_hash
                ],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, bool>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((der, pin, allowed)) = receipt else {
            return Ok(None);
        };
        if !allowed {
            return Err(Forbidden);
        }
        if pin != Sha256::digest(&der)[..] {
            return Err(Storage);
        }
        Ok(Some(der))
    }
}

impl Store {
    /// Bind a fresh, random 32-byte token to a device and the digest of the
    /// exact DER CSR. A device with any credential will require mTLS renewal.
    pub fn invite(
        &mut self,
        operator: &[u8; 32],
        device: &str,
        csr_hash: &[u8; 32],
        token: &[u8; 32],
        ttl_secs: u32,
    ) -> Result<()> {
        self.invite_as(
            OperatorAuth::Token(operator),
            device,
            csr_hash,
            token,
            ttl_secs,
        )
    }

    pub fn invite_as(
        &mut self,
        auth: OperatorAuth<'_>,
        device: &str,
        csr_hash: &[u8; 32],
        token: &[u8; 32],
        ttl_secs: u32,
    ) -> Result<()> {
        self.invite_with_mode_as(auth, device, Some(csr_hash), token, ttl_secs, false)
    }

    /// Authorize re-enrollment for an active device whose prior certificates
    /// are all pinned, unrevoked and strictly expired.
    pub fn invite_recovery_as(
        &mut self,
        auth: OperatorAuth<'_>,
        device: &str,
        csr_hash: &[u8; 32],
        token: &[u8; 32],
        ttl_secs: u32,
    ) -> Result<()> {
        self.invite_with_mode_as(auth, device, Some(csr_hash), token, ttl_secs, true)
    }

    /// Issue a one-time self-service enrollment ticket without a pre-supplied CSR.
    /// The client generates its own ECDSA P-256 key and CSR during redemption.
    /// Permitted only for initial enrollment or explicit expired-certificate recovery.
    pub fn invite_ticket_as(
        &mut self,
        auth: OperatorAuth<'_>,
        device: &str,
        token: &[u8; 32],
        ttl_secs: u32,
        allow_expired_recovery: bool,
    ) -> Result<()> {
        self.invite_with_mode_as(auth, device, None, token, ttl_secs, allow_expired_recovery)
    }

    /// Atomically revoke all unrevoked certificates for an active device's current owner,
    /// cancel unredeemed invitations, keep the device active, and issue a fresh one-time
    /// self-service replacement enrollment link.
    /// Requires both `IssueInvitation` and `RevokeDevice` capabilities.
    pub fn replace_credentials_as(
        &mut self,
        auth: OperatorAuth<'_>,
        device: &str,
        token: &[u8; 32],
        ttl_secs: u32,
    ) -> Result<u64> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(actor_issue) =
            operator_with_capability(&tx, auth, OperatorCapability::IssueInvitation)?
        else {
            return Err(Forbidden);
        };
        if operator_with_capability(&tx, auth, OperatorCapability::RevokeDevice)?.is_none() {
            return Err(Forbidden);
        }
        if !(1..=3600).contains(&ttl_secs) {
            return Err(Forbidden);
        }
        let user: String = tx
            .query_row(
                "SELECT d.user_id
                 FROM devices d
                 JOIN users u ON u.id=d.user_id AND u.status='active'
                 LEFT JOIN user_profiles up ON up.user_id=u.id
                 JOIN device_policies p ON p.device_id=d.id
                 WHERE d.id=?1 AND d.status='active'
                   AND (up.expires_at IS NULL OR unixepoch()<up.expires_at)
                   AND EXISTS (SELECT 1 FROM certificates WHERE device_id=d.id AND user_id=d.user_id)",
                [device],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(Forbidden)?;
        let revoked = tx.execute(
            "INSERT INTO certificate_revocations(cert_id,actor,reason,revoked_at)
             SELECT c.id,?3,'lost',unixepoch()
             FROM certificates c
             WHERE c.device_id=?1 AND c.user_id=?2
               AND NOT EXISTS (SELECT 1 FROM certificate_revocations r WHERE r.cert_id=c.id)",
            params![device, &user, &actor_issue],
        )? as u64;
        tx.execute(
            "DELETE FROM enrollment_invitations
             WHERE device_id=?1
               AND NOT EXISTS (
                   SELECT 1 FROM certificate_issuances ci
                   WHERE ci.token_hash=enrollment_invitations.token_hash
               )",
            [device],
        )?;
        require_write(tx.execute(
            "INSERT INTO enrollment_invitations
                (token_hash,csr_hash,device_id,user_id,actor,renewal,recovery,created_at,expires_at)
             VALUES (?1,NULL,?2,?3,?4,0,1,unixepoch(),unixepoch()+?5)",
            params![
                &Sha256::digest(token)[..],
                device,
                &user,
                &actor_issue,
                ttl_secs
            ],
        )?)?;
        require_write(tx.execute(
            "INSERT INTO audit_logs(actor,action,target_id,reason,created_at)
             VALUES (?1,'credential_replaced',?2,?3,unixepoch())",
            params![&actor_issue, device, format!("revoked={revoked}")],
        )?)?;
        tx.commit()?;
        Ok(revoked)
    }

    /// Look up non-secret metadata for an active, unspent one-time self-enrollment ticket.
    pub fn lookup_self_enrollment(&self, token: &[u8; 32]) -> Result<SelfEnrollmentInfo> {
        let tx = self.0.unchecked_transaction()?;
        let token_hash = Sha256::digest(token);
        tx.query_row(
            "SELECT i.device_id, pr.display_name, pr.device_type, u.username,
                    coalesce(up.user_kind,'employee'), up.department, up.expires_at,
                    p.vlan_id, i.expires_at
             FROM enrollment_invitations i
             JOIN local_operators a ON a.id=i.actor AND a.role='admin' AND a.enabled
             JOIN devices d ON d.id=i.device_id AND d.user_id=i.user_id AND d.status='active'
             JOIN users u ON u.id=i.user_id AND u.status='active'
             LEFT JOIN user_profiles up ON up.user_id=u.id
             JOIN device_policies p ON p.device_id=d.id
             LEFT JOIN device_profiles pr ON pr.device_id=d.id
             WHERE i.token_hash=?1 AND i.csr_hash IS NULL AND i.renewal=0
               AND i.created_at<=unixepoch() AND unixepoch()<i.expires_at
               AND (up.expires_at IS NULL OR unixepoch()<up.expires_at)
               AND NOT EXISTS (SELECT 1 FROM certificate_issuances WHERE token_hash=?1)",
            [&token_hash[..]],
            |row| {
                let kind_str: String = row.get(4)?;
                let owner_kind = UserKind::parse(&kind_str).ok_or(rusqlite::Error::InvalidQuery)?;
                Ok(SelfEnrollmentInfo {
                    device_id: row.get(0)?,
                    display_name: row.get(1)?,
                    device_type: row.get(2)?,
                    owner_username: row.get(3)?,
                    owner_kind,
                    owner_department: row.get(5)?,
                    owner_expires_at: row.get(6)?,
                    vlan: row.get(7)?,
                    expires_at: row.get(8)?,
                })
            },
        )
        .optional()?
        .ok_or(Forbidden)
    }

    fn invite_with_mode_as(
        &mut self,
        auth: OperatorAuth<'_>,
        device: &str,
        csr_hash: Option<&[u8; 32]>,
        token: &[u8; 32],
        ttl_secs: u32,
        allow_expired_recovery: bool,
    ) -> Result<()> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = operator_with_capability(&tx, auth, OperatorCapability::IssueInvitation)?
            .ok_or(Forbidden)?;
        if !(1..=3600).contains(&ttl_secs) {
            return Err(Forbidden);
        }
        let (user, has_cert): (String, bool) = tx
            .query_row(
                "SELECT d.user_id,
                        EXISTS (SELECT 1 FROM certificates WHERE device_id=d.id AND user_id=d.user_id)
                 FROM devices d
                 JOIN users u ON u.id=d.user_id AND u.status='active'
                 LEFT JOIN user_profiles up ON up.user_id=u.id
                 JOIN device_policies p ON p.device_id=d.id
                 WHERE d.id=?1 AND d.status='active'
                   AND (up.expires_at IS NULL OR unixepoch()<up.expires_at)
                   AND (?2 IS NULL OR NOT EXISTS (SELECT 1 FROM certificate_issuances WHERE csr_hash=?2))",
                params![device, csr_hash.map(|h| &h[..])],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or(Forbidden)?;
        let (renewal, recovery) = if allow_expired_recovery {
            if !all_certificates_expired_unrevoked(&tx, device, &user)? {
                return Err(Forbidden);
            }
            (false, true)
        } else if csr_hash.is_none() {
            // Self-service tickets without pre-approved CSR only cover initial enrollment
            // (or explicit expired recovery above); mTLS renewal still requires a pinned CSR.
            if has_cert {
                return Err(Forbidden);
            }
            (false, false)
        } else {
            (has_cert, false)
        };
        require_write(tx.execute(
            "INSERT INTO enrollment_invitations
                (token_hash,csr_hash,device_id,user_id,actor,renewal,recovery,created_at,expires_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,unixepoch(),unixepoch()+?8)",
            params![
                &Sha256::digest(token)[..],
                csr_hash.map(|h| &h[..]),
                device,
                user,
                actor,
                renewal,
                recovery,
                ttl_secs
            ],
        )?)?;
        let reason = if recovery {
            if csr_hash.is_none() {
                "self_recovery"
            } else {
                "recovery"
            }
        } else if renewal {
            "renewal"
        } else if csr_hash.is_none() {
            "self_initial"
        } else {
            "initial"
        };
        require_write(tx.execute(
            "INSERT INTO audit_logs(actor,action,target_id,reason,created_at)
             VALUES (?1,'invitation_created',?2,?3,unixepoch())",
            params![actor, device, reason],
        )?)?;
        tx.commit()?;
        Ok(())
    }

    /// Authorize and sign once, or recover a committed leaf after a lost reply.
    /// The caller must validate the CSR and supply the verified mTLS identity
    /// for renewal. No certificate may be released before this call succeeds.
    pub fn issue(
        &mut self,
        token: &[u8; 32],
        csr_hash: &[u8; 32],
        issuer_id: &str,
        current: Option<&Identity<'_>>,
        sign: impl FnOnce() -> Result<IssuedCertificate>,
    ) -> Result<Vec<u8>> {
        self.issue_with_owner_cap(token, csr_hash, issuer_id, current, |_| sign())
    }

    /// Variant of [`Self::issue`] that passes any owner `expires_at` timestamp to
    /// the signer so guest certificates can be clamped to the owner's access window.
    pub fn issue_with_owner_cap(
        &mut self,
        token: &[u8; 32],
        csr_hash: &[u8; 32],
        issuer_id: &str,
        current: Option<&Identity<'_>>,
        sign: impl FnOnce(Option<i64>) -> Result<IssuedCertificate>,
    ) -> Result<Vec<u8>> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let token_hash = Sha256::digest(token);
        let mut invite = Invitation::authorize(&tx, &token_hash, csr_hash, current.is_some())?;
        let prior = current.map(|peer| invite.prior(&tx, peer)).transpose()?;
        if let Some(der) = invite.replay(&tx, &token_hash, csr_hash, issuer_id, prior.as_deref())? {
            return Ok(der);
        }
        if prior.is_none() {
            if invite.recovery {
                let eligible = if invite.self_service {
                    no_usable_certificates(&tx, &invite.device, &invite.user)?
                } else {
                    all_certificates_expired_unrevoked(&tx, &invite.device, &invite.user)?
                };
                if !eligible {
                    return Err(Forbidden);
                }
            } else if tx
                .prepare("SELECT 1 FROM certificates WHERE device_id=?1 AND user_id=?2")?
                .exists(params![&invite.device, &invite.user])?
            {
                return Err(Forbidden);
            }
        }

        let leaf = sign(invite.owner_expires_at)?;
        let now: i64 = tx.query_row("SELECT unixepoch()", [], |row| row.get(0))?;
        if now >= invite.expires_at {
            return Err(Forbidden);
        }
        if let Some(owner_exp) = invite.owner_expires_at
            && (now >= owner_exp || leaf.not_after > owner_exp)
        {
            return Err(Forbidden);
        }
        if issuer_id.is_empty() || !(leaf.not_before..leaf.not_after).contains(&now) {
            return Err(Storage);
        }
        let pin = Sha256::digest(&leaf.der);
        let cert_id = format!("{pin:x}");
        require_write(tx.execute(
            "INSERT INTO certificates(id,issuer_id,serial,user_id,device_id,not_before,not_after)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![
                cert_id,
                issuer_id,
                leaf.serial,
                invite.user,
                invite.device,
                leaf.not_before,
                leaf.not_after
            ],
        )?)?;
        require_write(tx.execute(
            "INSERT INTO certificate_fingerprints(cert_id,fingerprint) VALUES (?1,?2)",
            params![cert_id, &pin[..]],
        )?)?;
        require_write(tx.execute(
            "INSERT INTO certificate_issuances(token_hash,csr_hash,cert_id,prior_cert_id,der,issued_at)
             VALUES (?1,?2,?3,?4,?5,?6)",
            params![&token_hash[..], csr_hash, cert_id, prior, leaf.der, now],
        )?)?;
        let action = if prior.is_some() {
            "certificate_renewed"
        } else {
            "certificate_issued"
        };
        let reason = if invite.recovery {
            "recovery"
        } else {
            "invitation"
        };
        require_write(tx.execute(
            "INSERT INTO audit_logs(actor,action,target_id,reason,created_at)
             VALUES (?1,?2,?3,?4,?5)",
            params![invite.actor, action, cert_id, reason, now],
        )?)?;
        tx.commit()?;
        Ok(leaf.der)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RevocationReason;
    use rusqlite::Connection;

    const ADMIN: [u8; 32] = [1; 32];
    const CSR: [u8; 32] = [2; 32];
    const TOKEN: [u8; 32] = [3; 32];

    fn fixture() -> rusqlite::Result<Store> {
        let mut db = Connection::open_in_memory()?;
        db.execute_batch(crate::MIGRATION_001)?;
        crate::migrate_v1(&mut db)?;
        crate::migrate_v2(&mut db)?;
        crate::migrate_v3(&mut db)?;
        crate::migrate_v4(&mut db)?;
        crate::migrate_v5(&mut db)?;
        crate::migrate_v6(&mut db)?;
        crate::migrate_v7(&mut db)?;
        crate::migrate_v8(&mut db)?;
        crate::migrate_v9(&mut db)?;
        crate::migrate_v10(&mut db)?;
        crate::migrate_v11(&mut db)?;
        crate::migrate_v12(&mut db)?;
        crate::migrate_v13(&mut db)?;
        crate::migrate_v14(&mut db)?;
        crate::migrate_v15(&mut db)?;
        crate::migrate_v16(&mut db)?;
        let store = Store(db);
        store.0.execute_batch(
            "INSERT INTO users VALUES ('u','user','active');
             INSERT INTO devices VALUES ('a','u','active'),('b','u','active');
             INSERT INTO device_policies VALUES ('a',10,1),('b',20,1);",
        )?;
        store.0.execute(
            "INSERT INTO local_operators VALUES ('admin',?1,'admin',1),('viewer',?2,'viewer',1)",
            params![&Sha256::digest(ADMIN)[..], &Sha256::digest([5; 32])[..]],
        )?;
        Ok(store)
    }

    fn signed(serial: u8, byte: u8) -> IssuedCertificate {
        IssuedCertificate {
            serial: vec![serial],
            der: vec![byte; 64],
            not_before: 0,
            not_after: i64::MAX,
        }
    }

    fn unexpected() -> Result<IssuedCertificate> {
        panic!("a rejected request or replay must not invoke the signer")
    }

    #[test]
    fn authorization_precedes_signing_and_checks_live_state() -> Result<()> {
        let mut store = fixture()?;
        for (key, device, ttl) in [
            ([5; 32], "a", 60),
            ([6; 32], "absent", 60),
            (ADMIN, "a", 0),
            (ADMIN, "a", 3601),
        ] {
            assert_eq!(
                store.invite(&key, device, &CSR, &TOKEN, ttl),
                Err(Forbidden)
            );
        }
        store.invite(&ADMIN, "a", &CSR, &TOKEN, 3600)?;
        assert!(
            store
                .0
                .execute("UPDATE enrollment_invitations SET device_id='b'", [],)
                .is_err()
        );
        for update in [
            "UPDATE local_operators SET enabled=0",
            "UPDATE local_operators SET role='viewer'",
            "UPDATE devices SET status='disabled'",
            "UPDATE users SET status='disabled'",
            "DELETE FROM device_policies",
            "UPDATE enrollment_invitations SET created_at=1,expires_at=2",
        ] {
            let mut store = fixture()?;
            store.invite(&ADMIN, "a", &CSR, &TOKEN, 60)?;
            store.0.execute(update, [])?;
            assert_eq!(
                store.issue(&TOKEN, &CSR, "ca", None, unexpected),
                Err(Forbidden),
                "{update}"
            );
        }
        assert_eq!(
            store.issue(&TOKEN, &[4; 32], "ca", None, unexpected),
            Err(Forbidden)
        );
        store.issue(&TOKEN, &CSR, "ca", None, || Ok(signed(1, 1)))?;
        store
            .revoke_device(&ADMIN, "a", RevocationReason::Lost)
            .unwrap();
        assert_eq!(
            store.issue(&TOKEN, &CSR, "ca", None, unexpected),
            Err(Forbidden)
        );
        Ok(())
    }

    #[test]
    fn skipped_audits_roll_back_invitation_and_issuance_and_permit_retry() -> Result<()> {
        let mut store = fixture()?;
        store.0.execute_batch(
            "CREATE TEMP TRIGGER skip_audit BEFORE INSERT ON audit_logs
             BEGIN SELECT RAISE(IGNORE); END;",
        )?;
        assert_eq!(store.invite(&ADMIN, "a", &CSR, &TOKEN, 60), Err(Storage));
        store.0.execute_batch("DROP TRIGGER skip_audit")?;
        store.invite(&ADMIN, "a", &CSR, &TOKEN, 60)?;
        assert_eq!(
            store.issue(&TOKEN, &CSR, "ca", None, || Err(Storage)),
            Err(Storage)
        );
        store.0.execute_batch(
            "CREATE TEMP TRIGGER skip_audit BEFORE INSERT ON audit_logs
             BEGIN SELECT RAISE(IGNORE); END;",
        )?;
        assert_eq!(
            store.issue(&TOKEN, &CSR, "ca", None, || Ok(signed(1, 1))),
            Err(Storage)
        );
        assert!(
            store
                .0
                .prepare(
                    "SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM certificates)
                     AND NOT EXISTS (SELECT 1 FROM certificate_fingerprints)
                     AND NOT EXISTS (SELECT 1 FROM certificate_issuances)"
                )?
                .exists([])?
        );
        store.0.execute_batch("DROP TRIGGER skip_audit")?;
        let result = store.issue(&TOKEN, &CSR, "ca", None, || Ok(signed(1, 1)))?;
        for sql in [
            "DELETE FROM certificate_issuances",
            "UPDATE certificate_issuances SET der=x'01'",
        ] {
            assert!(store.0.execute(sql, []).is_err());
        }
        assert_eq!(store.issue(&TOKEN, &CSR, "ca", None, unexpected)?, result);
        assert_eq!(
            store
                .0
                .query_row("SELECT count(*) FROM audit_logs", [], |row| row
                    .get::<_, i64>(0))?,
            2
        );
        Ok(())
    }

    #[test]
    fn bind_receipts_to_token_csr_issuer_device_and_original_renewal_identity() -> Result<()> {
        let mut store = fixture()?;
        let competing_token = [7; 32];
        let other_csr = [8; 32];
        let other_token = [9; 32];
        store.invite(&ADMIN, "a", &CSR, &TOKEN, 60)?;
        store.invite(&ADMIN, "b", &CSR, &competing_token, 60)?;
        store.invite(&ADMIN, "a", &other_csr, &other_token, 60)?;
        let initial = store.issue(&TOKEN, &CSR, "old", None, || Ok(signed(1, 1)))?;
        assert_eq!(
            store.issue(&competing_token, &CSR, "old", None, unexpected),
            Err(Forbidden)
        );
        assert_eq!(
            store.issue(&other_token, &other_csr, "old", None, unexpected),
            Err(Forbidden)
        );
        let previous = Identity {
            issuer_id: "old",
            serial: &[1],
            fingerprint: &Sha256::digest(initial),
        };
        let renewal_token = [10; 32];
        store.invite(&ADMIN, "a", &other_csr, &renewal_token, 60)?;
        assert_eq!(
            store.issue(&renewal_token, &other_csr, "new", None, unexpected),
            Err(Forbidden)
        );
        let renewed = store.issue(&renewal_token, &other_csr, "new", Some(&previous), || {
            Ok(signed(1, 2))
        })?;
        let new = Identity {
            issuer_id: "new",
            serial: &[1],
            fingerprint: &Sha256::digest(&renewed),
        };
        assert!(store.check_identity(&previous)?.is_ok() && store.check_identity(&new)?.is_ok());
        assert_eq!(
            store.issue(
                &renewal_token,
                &other_csr,
                "new",
                Some(&previous),
                unexpected
            )?,
            renewed
        );
        assert_eq!(
            store.issue(
                &renewal_token,
                &other_csr,
                "old",
                Some(&previous),
                unexpected
            ),
            Err(Forbidden)
        );
        assert_eq!(
            store.issue(&renewal_token, &other_csr, "new", Some(&new), unexpected),
            Err(Forbidden)
        );
        store.0.execute(
            "INSERT INTO certificate_revocations
             SELECT id,'admin','lost',unixepoch() FROM certificates WHERE issuer_id='old'",
            [],
        )?;
        assert_eq!(
            store.issue(
                &renewal_token,
                &other_csr,
                "new",
                Some(&previous),
                unexpected
            ),
            Err(Forbidden)
        );
        assert!(store.check_identity(&new)?.is_ok());
        Ok(())
    }

    #[test]
    fn expired_only_recovery_reenrolls_without_weakening_renewal_or_revocation() -> Result<()> {
        let mut store = fixture()?;
        store.0.execute_batch(
            "INSERT INTO certificates VALUES ('old-expired','old',x'01','u','a',1,2);
             INSERT INTO certificate_fingerprints VALUES ('old-expired',randomblob(32));",
        )?;
        let recovery_csr = [11; 32];
        let recovery_token = [12; 32];
        // Normal invitation produces renewal=1, which cannot redeem without mTLS.
        store.invite(&ADMIN, "a", &[13; 32], &[14; 32], 60)?;
        assert_eq!(
            store.issue(&[14; 32], &[13; 32], "new", None, unexpected),
            Err(Forbidden)
        );
        // Recovery invitation is denied for devices with no certificates or revoked/valid certs.
        assert_eq!(
            store.invite_recovery_as(
                OperatorAuth::Token(&ADMIN),
                "b",
                &recovery_csr,
                &recovery_token,
                60,
            ),
            Err(Forbidden)
        );
        assert_eq!(
            store.invite_recovery_as(
                OperatorAuth::Token(&[5; 32]),
                "a",
                &recovery_csr,
                &recovery_token,
                60,
            ),
            Err(Forbidden)
        );
        store.invite_recovery_as(
            OperatorAuth::Token(&ADMIN),
            "a",
            &recovery_csr,
            &recovery_token,
            60,
        )?;
        // Cannot redeem recovery invitation via mTLS renewal path.
        let der = store.issue(&recovery_token, &recovery_csr, "new", None, || {
            Ok(signed(2, 9))
        })?;
        assert_eq!(der, vec![9; 64]);
        // Retry with the same recovery invitation replays the committed leaf without calling sign().
        assert_eq!(
            store.issue(&recovery_token, &recovery_csr, "new", None, unexpected)?,
            der
        );
        // Once a valid cert exists, another recovery invitation is denied.
        assert_eq!(
            store.invite_recovery_as(OperatorAuth::Token(&ADMIN), "a", &[15; 32], &[16; 32], 60,),
            Err(Forbidden)
        );
        // Revoked expired certificates also block recovery even if re-enabled directly.
        store.0.execute_batch(
            "INSERT INTO devices VALUES ('rev','u','active');
             INSERT INTO device_policies VALUES ('rev',10,1);
             INSERT INTO certificates VALUES ('rev-exp','old',x'02','u','rev',1,2);
             INSERT INTO certificate_fingerprints VALUES ('rev-exp',randomblob(32));
             INSERT INTO certificate_revocations VALUES ('rev-exp','admin','lost',3);",
        )?;
        assert_eq!(
            store.invite_recovery_as(OperatorAuth::Token(&ADMIN), "rev", &[17; 32], &[18; 32], 60,),
            Err(Forbidden)
        );
        Ok(())
    }

    #[test]
    fn replace_credentials_revokes_lost_certs_preserves_active_device_and_rolls_back() -> Result<()>
    {
        let mut store = fixture()?;
        let t1 = [0x31u8; 32];
        let csr1 = [0x41u8; 32];
        // Cannot replace when device has no certificates yet.
        assert_eq!(
            store.replace_credentials_as(OperatorAuth::Token(&ADMIN), "a", &t1, 900),
            Err(Forbidden)
        );
        store.invite_ticket_as(OperatorAuth::Token(&ADMIN), "a", &t1, 600, false)?;
        let leaf1 = store.issue(&t1, &csr1, "ca", None, || Ok(signed(1, 1)))?;
        let id1 = Identity {
            issuer_id: "ca",
            serial: &[1],
            fingerprint: &Sha256::digest(&leaf1),
        };
        assert!(store.check_identity(&id1)?.is_ok());

        // Viewer is denied.
        let t2 = [0x32u8; 32];
        assert_eq!(
            store.replace_credentials_as(OperatorAuth::Token(&[5; 32]), "a", &t2, 900),
            Err(Forbidden)
        );

        // Audit failure rolls back both revocation and invitation atomically.
        store.0.execute_batch(
            "CREATE TEMP TRIGGER skip_replace_audit BEFORE INSERT ON audit_logs
             WHEN NEW.action='credential_replaced'
             BEGIN SELECT RAISE(IGNORE); END;",
        )?;
        assert_eq!(
            store.replace_credentials_as(OperatorAuth::Token(&ADMIN), "a", &t2, 900),
            Err(Storage)
        );
        store.0.execute_batch("DROP TRIGGER skip_replace_audit")?;
        assert!(store.check_identity(&id1)?.is_ok());

        // Authorized replacement revokes old cert, keeps device active, and issues new ticket.
        assert_eq!(
            store.replace_credentials_as(OperatorAuth::Token(&ADMIN), "a", &t2, 900)?,
            1
        );
        assert!(store.check_identity(&id1)?.is_err());
        let info = store.lookup_self_enrollment(&t2)?;
        assert_eq!(info.device_id, "a");

        // If replacement link expires or is superseded before redemption, re-issuing works with 0 new revocations.
        let t3 = [0x33u8; 32];
        assert_eq!(
            store.replace_credentials_as(OperatorAuth::Token(&ADMIN), "a", &t3, 900)?,
            0
        );
        assert_eq!(store.lookup_self_enrollment(&t2), Err(Forbidden));

        // Redeem replacement ticket with a fresh CSR and verify new credential authenticates.
        let csr2 = [0x42u8; 32];
        let leaf2 = store.issue(&t3, &csr2, "ca", None, || Ok(signed(2, 2)))?;
        let id2 = Identity {
            issuer_id: "ca",
            serial: &[2],
            fingerprint: &Sha256::digest(&leaf2),
        };
        assert!(store.check_identity(&id2)?.is_ok());
        assert!(store.check_identity(&id1)?.is_err());

        // Permanently revoked (disabled) device cannot use replace_credentials_as.
        store
            .revoke_device(&ADMIN, "a", crate::RevocationReason::Lost)
            .unwrap();
        let t4 = [0x34u8; 32];
        assert_eq!(
            store.replace_credentials_as(OperatorAuth::Token(&ADMIN), "a", &t4, 900),
            Err(Forbidden)
        );
        Ok(())
    }
}
