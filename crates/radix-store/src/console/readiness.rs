//! Current local authentication prerequisites. Neither historical grants nor
//! accounting activity determine whether credentials can be used again.
use super::{
    ConsoleCertificate, ConsoleDevice, ConsoleError, ConsolePage, OperatorAccess,
    OperatorCapability, Paged, check_text, list,
};
use rusqlite::{Row, Transaction, params};

/// The first local condition to address. Ready and Expiring describe local
/// records only. Client possession, issuer trust and connectivity are untested.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleReadiness {
    Disabled,
    OwnerDisabled,
    NoPolicy,
    NoCertificate,
    Revoked,
    Expired,
    NotYetValid,
    Unpinned,
    Expiring,
    Ready,
}

/// State of one stored certificate, independent of device and owner switches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleCertificateState {
    Revoked,
    Expired,
    NotYetValid,
    Unpinned,
    Expiring,
    Valid,
}

// The device and certificate pages use the same exclusive categories. Match
// the inclusive not_after boundary in eap::policy and Store::grant_valid.
// Materialize a single clock reading for all rows, including paged results.
const CLOCK: &str = "clock AS MATERIALIZED (SELECT unixepoch() AS checked_at)";
pub(super) const CERTIFICATES: &str = "
    records AS (
        SELECT c.rowid AS cert_rowid,c.device_id,c.user_id,c.issuer_id,c.not_before,c.not_after,r.revoked_at,
            CASE WHEN r.cert_id IS NOT NULL THEN 'revoked'
                 WHEN checked_at>c.not_after THEN 'expired'
                 WHEN f.cert_id IS NULL THEN 'unpinned'
                 WHEN checked_at<c.not_before THEN 'pending'
                 WHEN c.not_after<=checked_at+7*86400 THEN 'expiring'
                 ELSE 'valid' END AS state
        FROM certificates c
        LEFT JOIN certificate_revocations r ON r.cert_id=c.id
        LEFT JOIN certificate_fingerprints f ON f.cert_id=c.id
        CROSS JOIN clock
        WHERE ?1 IS NULL OR c.device_id=?1
    )";

pub(super) fn certificates(
    tx: &Transaction<'_>,
    device: Option<&str>,
    limit: u16,
    offset: i64,
) -> rusqlite::Result<Vec<ConsoleCertificate>> {
    list(
        tx,
        &format!(
            "WITH {CLOCK}, {CERTIFICATES}
             SELECT CAST(cert_rowid AS TEXT),device_id,
                    CASE WHEN length(issuer_id)>16 THEN substr(issuer_id,1,16)||'…'
                         ELSE issuer_id END,
                    not_before,not_after,revoked_at,state,
                    d.status<>'active' OR u.status<>'active'
             FROM records JOIN devices d ON d.id=records.device_id
             JOIN users u ON u.id=d.user_id
             ORDER BY not_before DESC,cert_rowid DESC LIMIT ?2 OFFSET ?3"
        ),
        params![device, limit, offset],
        |row| {
            Ok(ConsoleCertificate {
                id: row.get(0)?,
                device_id: row.get(1)?,
                issuer_id: row.get(2)?,
                not_before: row.get(3)?,
                not_after: row.get(4)?,
                revoked_at: row.get(5)?,
                access_disabled: row.get(7)?,
                state: match row.get::<_, String>(6)?.as_str() {
                    "revoked" => ConsoleCertificateState::Revoked,
                    "expired" => ConsoleCertificateState::Expired,
                    "pending" => ConsoleCertificateState::NotYetValid,
                    "unpinned" => ConsoleCertificateState::Unpinned,
                    "expiring" => ConsoleCertificateState::Expiring,
                    "valid" => ConsoleCertificateState::Valid,
                    _ => return Err(rusqlite::Error::InvalidQuery),
                },
            })
        },
    )
}

fn device(row: &Row<'_>) -> rusqlite::Result<ConsoleDevice> {
    let owner_kind_str: String = row.get("owner_kind")?;
    let owner_kind =
        crate::UserKind::parse(&owner_kind_str).ok_or(rusqlite::Error::InvalidQuery)?;
    Ok(ConsoleDevice {
        id: row.get("id")?,
        active: row.get("active")?,
        owner_id: row.get("owner_id")?,
        owner_username: row.get("owner_username")?,
        owner_kind,
        owner_department: row.get("owner_department")?,
        owner_expires_at: row.get("owner_expires_at")?,
        owner_active: row.get("owner_active")?,
        vlan: row.get("vlan_id")?,
        policy_version: row.get("policy_version")?,
        credential_count: row.get("total")?,
        revoked_credentials: row.get("revoked")?,
        expired_credentials: row.get("expired")?,
        pending_credentials: row.get("pending")?,
        unpinned_credentials: row.get("unpinned")?,
        usable_credentials: row.get("usable")?,
        last_expired_at: row.get("last_expired_at")?,
        next_valid_at: row.get("next_valid_at")?,
        usable_until: row.get("usable_until")?,
        checked_at: row.get("checked_at")?,
        disabled_reason: row.get("reason")?,
        disabled_at: row.get("disabled_at")?,
        readiness: match row.get::<_, String>("readiness")?.as_str() {
            "disabled" => ConsoleReadiness::Disabled,
            "owner_disabled" => ConsoleReadiness::OwnerDisabled,
            "no_policy" => ConsoleReadiness::NoPolicy,
            "no_certificate" => ConsoleReadiness::NoCertificate,
            "revoked" => ConsoleReadiness::Revoked,
            "expired" => ConsoleReadiness::Expired,
            "pending" => ConsoleReadiness::NotYetValid,
            "unpinned" => ConsoleReadiness::Unpinned,
            "expiring" => ConsoleReadiness::Expiring,
            "ready" => ConsoleReadiness::Ready,
            _ => return Err(rusqlite::Error::InvalidQuery),
        },
        open_bindings: row.get("open_bindings")?,
        display_name: row.get("display_name")?,
        device_type: row.get("device_type")?,
        profile_version: row.get("profile_version")?,
    })
}

/// Return a bounded page plus the matching total for the first-page dashboard.
/// Evaluate eligibility before pagination. Resolve audit details and accounting
/// only for the selected devices, without multiplying the certificate counts.
pub(super) fn devices(
    tx: &Transaction<'_>,
    access: OperatorAccess,
    query: Option<&str>,
    exact: Option<&str>,
    owner: Option<&str>,
    window: ConsolePage,
    attention: bool,
) -> Result<(Paged<Vec<ConsoleDevice>>, i64), ConsoleError> {
    let (limit, offset) = window.sql()?;
    check_text(query)?;
    check_text(exact)?;
    check_text(owner)?;
    let mut total = 0;
    let rows = list(
        tx,
        &format!(
            "WITH {CLOCK}, {CERTIFICATES},
             inventory AS (
                SELECT d.id,d.status='active' AS active,u.id AS owner_id,u.username AS owner_username,
                       coalesce(up.user_kind,'employee') AS owner_kind,
                       up.department AS owner_department,
                       up.expires_at AS owner_expires_at,
                       (u.status='active' AND (up.expires_at IS NULL OR checked_at<=up.expires_at)) AS owner_active,
                       p.vlan_id,p.policy_version,profile.display_name,profile.device_type,
                       coalesce(profile.profile_version,0) AS profile_version,
                       count(c.cert_rowid) AS total,
                       count(*) FILTER (WHERE state='revoked') AS revoked,
                       count(*) FILTER (WHERE state='expired') AS expired,
                       count(*) FILTER (WHERE state='pending') AS pending,
                       count(*) FILTER (WHERE state='unpinned') AS unpinned,
                       count(*) FILTER (WHERE state IN ('valid','expiring')) AS usable,
                       count(*) FILTER (WHERE state='valid') AS long_lived,
                       max(c.not_after) FILTER (WHERE state='expired') AS last_expired_at,
                       min(c.not_before) FILTER (WHERE state='pending') AS next_valid_at,
                       max(c.not_after) FILTER (WHERE state IN ('valid','expiring')) AS usable_until
                FROM devices d JOIN users u ON u.id=d.user_id
                CROSS JOIN clock
                LEFT JOIN user_profiles up ON up.user_id=u.id
                LEFT JOIN device_policies p ON p.device_id=d.id
                LEFT JOIN device_profiles profile ON profile.device_id=d.id
                LEFT JOIN records c ON c.device_id=d.id AND c.user_id=d.user_id
                WHERE (?1 IS NULL OR d.id=?1)
                  AND (?7 IS NULL OR d.user_id=?7)
                  AND (?2 IS NULL OR instr(lower(d.id),lower(?2))>0
                       OR instr(lower(u.username),lower(?2))>0
                       OR instr(lower(u.id),lower(?2))>0
                       OR instr(lower(coalesce(up.department,'')),lower(?2))>0
                       OR instr(lower(profile.display_name),lower(?2))>0
                       OR instr(lower(profile.device_type),lower(?2))>0)
                GROUP BY d.id
             ),
             evaluated AS (
                SELECT *,CASE WHEN NOT active THEN 'disabled'
                              WHEN NOT owner_active THEN 'owner_disabled'
                              WHEN vlan_id IS NULL THEN 'no_policy'
                              WHEN total=0 THEN 'no_certificate'
                              WHEN long_lived>0 THEN 'ready'
                              WHEN usable>0 THEN 'expiring'
                              WHEN unpinned>0 THEN 'unpinned'
                              WHEN pending>0 THEN 'pending'
                              WHEN expired>0 THEN 'expired'
                              ELSE 'revoked' END AS readiness
                FROM inventory
             ),
             page AS (
                SELECT *,count(*) OVER () AS matches,
                       (?3 AND readiness='expiring') AS warning,
                       coalesce(display_name,id) AS name
                FROM evaluated
                WHERE NOT ?3 OR readiness NOT IN ('disabled','owner_disabled','ready')
                ORDER BY warning,name COLLATE NOCASE,id LIMIT ?4 OFFSET ?5
             )
             SELECT page.*,checked_at,a.reason,a.created_at AS disabled_at,
                    (SELECT count(*) FROM certificates c JOIN grants g ON g.cert_id=c.id
                       JOIN accounting_bindings b ON b.grant_id=g.id
                       WHERE c.device_id=page.id AND b.closed_at IS NULL) AS open_bindings
             FROM page CROSS JOIN clock
             LEFT JOIN audit_logs a ON a.id=CASE WHEN ?6 AND NOT page.active THEN (
                 SELECT max(id) FROM audit_logs WHERE action='device_disabled' AND target_id=page.id
             ) END
             ORDER BY page.warning,page.name COLLATE NOCASE,page.id"
        ),
        params![
            exact,
            query,
            attention,
            limit,
            offset,
            access.allows(OperatorCapability::Audit),
            owner
        ],
        |row| {
            total = row.get("matches")?;
            device(row)
        },
    )?;
    Ok((window.finish(rows), total))
}
