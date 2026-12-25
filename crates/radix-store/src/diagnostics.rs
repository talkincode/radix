//! Read-only, redacted acceptance history for local operators.
use crate::{ConsolePage, OperatorAuth, Paged, Store};
use rusqlite::Transaction;
use std::{net::IpAddr, str::FromStr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditError {
    Forbidden,
    Invalid,
    Storage,
}

impl From<rusqlite::Error> for AuditError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

/// Maximum offset accepted when paging audit searches.
pub const MAX_AUDIT_SEARCH_OFFSET: u32 = 1_000_000;

/// A host or an aligned CIDR network in exactly one address family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditFilter {
    network: IpAddr,
    prefix: u8,
}

impl FromStr for AuditFilter {
    type Err = AuditError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let (host, length) = match input.split_once('/') {
            Some((host, length)) => (host, Some(length)),
            None => (input, None),
        };
        let network = host.parse::<IpAddr>().map_err(|_| AuditError::Invalid)?;
        let width = match network {
            IpAddr::V4(_) => 32,
            IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some() => return Err(AuditError::Invalid),
            IpAddr::V6(_) => 128,
        };
        let prefix = match length {
            None => width,
            Some(text) => text
                .parse::<u8>()
                .ok()
                .filter(|n| *n <= width && n.to_string() == text)
                .ok_or(AuditError::Invalid)?,
        };
        let zero_bits = match network {
            IpAddr::V4(ip) => ip.to_bits().trailing_zeros(),
            IpAddr::V6(ip) => ip.to_bits().trailing_zeros(),
        };
        if zero_bits < u32::from(width - prefix) {
            return Err(AuditError::Invalid);
        }
        Ok(Self { network, prefix })
    }
}

/// An accepted grant's public diagnostics. Family and transport describe the NAS link.
#[derive(Debug, PartialEq, Eq)]
pub struct AuditEvent {
    pub trace_id: i64,
    pub nas_id: String,
    pub family: u8,
    pub transport: String,
    pub vlan: u16,
    pub policy_version: i64,
    pub closed: bool,
    pub revoked: bool,
    pub tls_version: Option<String>,
    pub tls_group: Option<String>,
    pub transport_tls_version: Option<String>,
    pub transport_tls_group: Option<String>,
}

pub(crate) fn can_read(
    tx: &Transaction<'_>,
    token: &[u8; 32],
    allow_admin: bool,
) -> rusqlite::Result<bool> {
    Ok(
        crate::operators::resolve_operator(tx, crate::OperatorAuth::Token(token))?
            .is_some_and(|operator| allow_admin || operator.role == crate::ConsoleRole::Viewer),
    )
}

impl Store {
    /// Search address observations, including expired ones, in newest acceptance order.
    /// Authorization and diagnostics share one SQLite snapshot.
    pub fn audit_search(
        &self,
        token: &[u8; 32],
        filter: AuditFilter,
        limit: u16,
    ) -> Result<Vec<AuditEvent>, AuditError> {
        self.audit_search_as(crate::OperatorAuth::Token(token), filter, limit)
    }

    /// Optional read-only integrations must never receive an administrator credential.
    pub fn viewer_audit_search(
        &self,
        token: &[u8; 32],
        filter: AuditFilter,
        limit: u16,
    ) -> Result<Vec<AuditEvent>, AuditError> {
        self.search_as(
            OperatorAuth::Token(token),
            filter,
            None,
            ConsolePage::first(limit),
            false,
        )
        .map(|page| page.data)
    }

    pub fn audit_search_as(
        &self,
        auth: crate::OperatorAuth<'_>,
        filter: AuditFilter,
        limit: u16,
    ) -> Result<Vec<AuditEvent>, AuditError> {
        self.audit_search_page_as(auth, filter, ConsolePage::first(limit))
            .map(|page| page.data)
    }

    /// Search redacted acceptance history optionally scoped to one exact NAS ID.
    /// Useful on hub nodes serving multiple branches with overlapping IPv4 space.
    pub fn audit_search_for_nas(
        &self,
        token: &[u8; 32],
        filter: AuditFilter,
        nas_id: Option<&str>,
        limit: u16,
    ) -> Result<Vec<AuditEvent>, AuditError> {
        self.audit_search_for_nas_page(token, filter, nas_id, limit, 0)
    }

    /// Page redacted acceptance history optionally scoped to one exact NAS ID,
    /// skipping `offset` newest matching traces so older history is reachable.
    pub fn audit_search_for_nas_page(
        &self,
        token: &[u8; 32],
        filter: AuditFilter,
        nas_id: Option<&str>,
        limit: u16,
        offset: u32,
    ) -> Result<Vec<AuditEvent>, AuditError> {
        if offset > MAX_AUDIT_SEARCH_OFFSET {
            return Err(AuditError::Invalid);
        }
        valid_nas_scope(nas_id)?;
        self.search_as(
            OperatorAuth::Token(token),
            filter,
            nas_id,
            ConsolePage {
                limit,
                offset: u64::from(offset),
            },
            true,
        )
        .map(|page| page.data)
    }

    pub fn audit_search_page_as(
        &self,
        auth: OperatorAuth<'_>,
        filter: AuditFilter,
        window: ConsolePage,
    ) -> Result<Paged<Vec<AuditEvent>>, AuditError> {
        self.search_as(auth, filter, None, window, true)
    }

    /// Page redacted acceptance history for console readers, optionally scoped
    /// to one exact NAS ID. Administrators and viewers with diagnostics access
    /// may search, matching [`Self::audit_search_page_as`].
    pub fn audit_search_page_for_nas_as(
        &self,
        auth: OperatorAuth<'_>,
        filter: AuditFilter,
        nas_id: Option<&str>,
        window: ConsolePage,
    ) -> Result<Paged<Vec<AuditEvent>>, AuditError> {
        valid_nas_scope(nas_id)?;
        self.search_as(auth, filter, nas_id, window, true)
    }

    /// Optional read-only integrations (MCP) search, optionally scoped to one
    /// exact NAS ID. Like [`Self::viewer_audit_search`], administrator
    /// credentials are refused.
    pub fn viewer_audit_search_for_nas(
        &self,
        token: &[u8; 32],
        filter: AuditFilter,
        nas_id: Option<&str>,
        limit: u16,
    ) -> Result<Vec<AuditEvent>, AuditError> {
        self.viewer_audit_search_for_nas_page(token, filter, nas_id, limit, 0)
    }

    /// Page read-only integration (MCP) audit search results, optionally scoped
    /// to one exact NAS ID. Administrator credentials are refused.
    pub fn viewer_audit_search_for_nas_page(
        &self,
        token: &[u8; 32],
        filter: AuditFilter,
        nas_id: Option<&str>,
        limit: u16,
        offset: u32,
    ) -> Result<Vec<AuditEvent>, AuditError> {
        if offset > MAX_AUDIT_SEARCH_OFFSET {
            return Err(AuditError::Invalid);
        }
        valid_nas_scope(nas_id)?;
        self.search_as(
            OperatorAuth::Token(token),
            filter,
            nas_id,
            ConsolePage {
                limit,
                offset: u64::from(offset),
            },
            false,
        )
        .map(|page| page.data)
    }

    fn search_as(
        &self,
        auth: OperatorAuth<'_>,
        filter: AuditFilter,
        nas_id: Option<&str>,
        window: ConsolePage,
        allow_admin: bool,
    ) -> Result<Paged<Vec<AuditEvent>>, AuditError> {
        let tx = self.0.unchecked_transaction()?;
        let operator = crate::operators::resolve_operator(&tx, auth)?;
        if operator.is_none_or(|operator| {
            !operator
                .access
                .allows(crate::OperatorCapability::Diagnostics)
                || (!allow_admin && operator.role == crate::ConsoleRole::Admin)
        }) {
            return Err(AuditError::Forbidden);
        }
        let (take, skip) = window.sql().map_err(|_| AuditError::Invalid)?;
        let events = filter.search(&tx, nas_id, usize::from(take), skip)?;
        tx.commit()?;
        Ok(window.finish(events))
    }
}

/// Exact NAS IDs used to scope audit searches: 1 to 64 ASCII letters, digits,
/// `_`, `-` or `.`.
fn valid_nas_scope(nas_id: Option<&str>) -> Result<(), AuditError> {
    if let Some(nas) = nas_id
        && (nas.is_empty()
            || nas.len() > 64
            || !nas
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)))
    {
        return Err(AuditError::Invalid);
    }
    Ok(())
}

impl AuditFilter {
    fn overlaps(self, address: IpAddr, prefix: u8) -> bool {
        let shared = match (self.network, address) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (a.to_bits() ^ b.to_bits()).leading_zeros(),
            (IpAddr::V6(a), IpAddr::V6(b)) if b.to_ipv4_mapped().is_none() => {
                (a.to_bits() ^ b.to_bits()).leading_zeros()
            }
            _ => return false,
        };
        shared >= u32::from(self.prefix.min(prefix))
    }

    fn search(
        self,
        tx: &Transaction<'_>,
        nas_id: Option<&str>,
        limit: usize,
        mut offset: i64,
    ) -> Result<Vec<AuditEvent>, AuditError> {
        let family = if self.network.is_ipv4() { 4 } else { 6 };
        // Keep traces outermost in SQLite so we can stream in id order, probe the
        // grant and address indexes, and stop after the requested distinct traces.
        let mut stmt = tx.prepare(
            "SELECT t.id,a.address,a.prefix_len,t.nas_id,t.family,t.transport,
                    g.vlan_id,g.policy_version,b.closed_at IS NOT NULL,r.cert_id IS NOT NULL,
                    t.tls_version,t.tls_group,t.transport_tls_version,t.transport_tls_group
             FROM auth_traces t
             CROSS JOIN grants g ON g.trace_id=CAST(t.id AS TEXT) AND g.nas_id=t.nas_id
             CROSS JOIN session_addresses a ON a.grant_id=g.id AND a.family=?1
             LEFT JOIN accounting_bindings b ON b.grant_id=g.id AND b.accept_trace_id=t.id
             LEFT JOIN certificate_revocations r ON r.cert_id=g.cert_id
             WHERE t.decision='accept' AND (?2 IS NULL OR t.nas_id=?2)
             ORDER BY t.id DESC",
        )?;
        let mut rows = stmt.query(rusqlite::params![family, nas_id])?;
        let mut events = Vec::<AuditEvent>::with_capacity(limit);
        let mut previous_match = None;
        while let Some(row) = rows.next()? {
            let trace_id = row.get(0)?;
            if previous_match == Some(trace_id) {
                continue;
            }
            let address = if family == 4 {
                IpAddr::from(row.get::<_, [u8; 4]>(1)?)
            } else {
                IpAddr::from(row.get::<_, [u8; 16]>(1)?)
            };
            if !self.overlaps(address, row.get(2)?) {
                continue;
            }
            previous_match = Some(trace_id);
            if offset > 0 {
                offset -= 1;
                continue;
            }
            events.push(AuditEvent {
                trace_id,
                nas_id: row.get(3)?,
                family: row.get(4)?,
                transport: row.get(5)?,
                vlan: row.get(6)?,
                policy_version: row.get(7)?,
                closed: row.get(8)?,
                revoked: row.get(9)?,
                tls_version: row.get(10)?,
                tls_group: row.get(11)?,
                transport_tls_version: row.get(12)?,
                transport_tls_group: row.get(13)?,
            });
            if events.len() == limit {
                break;
            }
        }
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_and_network_overlap_is_symmetric_and_family_specific() {
        for (first, second, expected) in [
            ("0.0.0.0/0", "255.255.255.255", true),
            ("::/0", "::1", true),
            ("::/0", "0.0.0.0/0", false),
            ("192.0.2.128/25", "192.0.2.255/32", true),
            ("192.0.2.128/25", "192.0.2.0/25", false),
            ("2001:db8:0:0:8000::/65", "2001:db8:0:0:ffff::/80", true),
            ("2001:db8:0:0:8000::/65", "2001:db8::/65", false),
            ("2001:db8::1", "2001:db8::1/128", true),
            ("2001:0DB8:0010:0::1/128", "2001:db8:10::1", true),
            ("2001:db8::1", "2001:db8::2", false),
        ] {
            let a = first.parse::<AuditFilter>().unwrap();
            let b = second.parse::<AuditFilter>().unwrap();
            assert_eq!(a.overlaps(b.network, b.prefix), expected);
            assert_eq!(b.overlaps(a.network, a.prefix), expected);
        }
    }

    #[test]
    fn invalid_filters_never_widen_to_a_network_or_another_family() {
        for input in [
            "192.0.2.1/24",
            "192.0.2.1/33",
            "192.0.2.1/0",
            "192.0.2.0/+24",
            "2001:db8::1/64",
            "::/129",
            "::/064",
            "::/",
            "::/0/0",
            "fe80::1%en0",
            "::ffff:192.0.2.1",
            "::ffff:c000:200/120",
            "localhost",
        ] {
            assert_eq!(
                input.parse::<AuditFilter>(),
                Err(AuditError::Invalid),
                "{input}"
            );
        }
    }
}
