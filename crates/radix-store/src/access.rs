//! Operator views over recorded admission decisions and their verified grants.
use crate::{
    ConsoleError, ConsolePage, OperatorAccess, OperatorAuth, OperatorCapability, Paged, Store,
    console::{check_text, list},
};
use rusqlite::{OptionalExtension, Row, Transaction, params};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsoleAccessFilter<'a> {
    /// Include decisions at or after this Unix second.
    pub from: i64,
    /// Include decisions strictly before this Unix second.
    pub before: i64,
    /// Select the exact registered switch or access point.
    pub nas: Option<&'a str>,
    pub denied: bool,
}

impl ConsoleAccessFilter<'_> {
    fn validate(&self) -> Result<(), ConsoleError> {
        check_text(self.nas)?;
        if self.from >= self.before {
            return Err(ConsoleError::Invalid);
        }
        Ok(())
    }

    fn switch_condition(&self) -> &'static str {
        if self.nas.is_some() {
            "t.nas_id=?3"
        } else {
            "?3 IS NULL"
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleAccessEvent {
    pub trace_id: i64,
    pub created_at: i64,
    pub nas_id: String,
    /// Family used by the switch or access point to reach Radix.
    pub family: u8,
    pub transport: String,
    pub decision: String,
    /// Populated only by joining an accepted trace to its exact owning grant.
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub device_type: Option<String>,
    pub granted_vlan: Option<u16>,
    /// An associated accounting binding was recorded. This does not prove
    /// that the device is currently connected or that it obtained an address.
    pub session: Option<ConsoleAccessSession>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleAccessSession {
    pub closed_at: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsoleAccessSummary {
    pub accepted: i64,
    pub rejected: i64,
    pub last_at: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConsoleDeviceAccess {
    pub latest: Option<ConsoleAccessEvent>,
    pub latest_session: Option<ConsoleAccessEvent>,
}

const COMPLETED: &str = "(t.decision='accept' OR t.decision GLOB 'reject_*')";
const EVENT_COLUMNS: &str = "t.id,t.created_at,t.nas_id,t.family,t.transport,t.decision,
    c.device_id,dp.display_name,dp.device_type,g.vlan_id,b.grant_id IS NOT NULL,b.closed_at";
const EVENT_CONTEXT: &str = "LEFT JOIN device_profiles dp ON dp.device_id=c.device_id
    LEFT JOIN accounting_bindings b
        ON b.grant_id=g.id AND b.nas_id=t.nas_id AND b.accept_trace_id=t.id";
const FROM_TRACES: &str = "FROM auth_traces t
    LEFT JOIN grants g ON g.trace_id=CAST(t.id AS TEXT) AND g.nas_id=t.nas_id
        AND t.decision='accept'
    LEFT JOIN certificates c ON c.id=g.cert_id";

fn require_diagnostics(access: OperatorAccess) -> Result<(), ConsoleError> {
    if !access.allows(OperatorCapability::Diagnostics) {
        return Err(ConsoleError::Forbidden);
    }
    Ok(())
}

fn event(row: &Row<'_>) -> rusqlite::Result<ConsoleAccessEvent> {
    Ok(ConsoleAccessEvent {
        trace_id: row.get(0)?,
        created_at: row.get(1)?,
        nas_id: row.get(2)?,
        family: row.get(3)?,
        transport: row.get(4)?,
        decision: row.get(5)?,
        device_id: row.get(6)?,
        device_name: row.get(7)?,
        device_type: row.get(8)?,
        granted_vlan: row.get(9)?,
        session: if row.get(10)? {
            Some(ConsoleAccessSession {
                closed_at: row.get(11)?,
            })
        } else {
            None
        },
    })
}

pub(crate) fn recent_decisions(
    tx: &Transaction<'_>,
    access: OperatorAccess,
    limit: u16,
) -> rusqlite::Result<Vec<ConsoleAccessEvent>> {
    list(
        tx,
        &format!(
            "SELECT {EVENT_COLUMNS} {FROM_TRACES} {EVENT_CONTEXT}
                  WHERE {COMPLETED} ORDER BY t.id DESC LIMIT ?1"
        ),
        [limit],
        |row| {
            let mut record = event(row)?;
            if !access.allows(OperatorCapability::Diagnostics) {
                record.granted_vlan = None;
                record.session = None;
            }
            Ok(record)
        },
    )
}

fn access_summary(
    tx: &Transaction<'_>,
    filter: ConsoleAccessFilter<'_>,
) -> rusqlite::Result<ConsoleAccessSummary> {
    tx.query_row(
        &format!(
            "SELECT count(CASE WHEN t.decision='accept' THEN 1 END),
                    count(CASE WHEN t.decision GLOB 'reject_*' THEN 1 END),
                    max(t.created_at)
             FROM auth_traces t
             WHERE {COMPLETED} AND t.created_at>=?1 AND t.created_at<?2 AND {}",
            filter.switch_condition()
        ),
        params![filter.from, filter.before, filter.nas],
        |row| {
            Ok(ConsoleAccessSummary {
                accepted: row.get(0)?,
                rejected: row.get(1)?,
                last_at: row.get(2)?,
            })
        },
    )
}

fn device_event(
    tx: &Transaction<'_>,
    device: &str,
    with_session: bool,
) -> rusqlite::Result<Option<ConsoleAccessEvent>> {
    tx.query_row(
        &format!(
            "SELECT {EVENT_COLUMNS}
             FROM certificates c
             JOIN grants g ON g.cert_id=c.id
             JOIN auth_traces t ON t.id=CAST(g.trace_id AS INTEGER) AND t.nas_id=g.nas_id
                 AND CAST(t.id AS TEXT)=g.trace_id AND t.decision='accept'
             {EVENT_CONTEXT}
             WHERE c.device_id=?1 AND (NOT ?2 OR b.grant_id IS NOT NULL)
             ORDER BY t.created_at DESC,t.id DESC LIMIT 1"
        ),
        params![device, with_session],
        event,
    )
    .optional()
}

fn registered_switches(tx: &Transaction<'_>) -> Result<Vec<String>, ConsoleError> {
    Ok(list(
        tx,
        "SELECT id FROM nas_devices ORDER BY id LIMIT 100",
        [],
        |row| row.get(0),
    )?)
}

impl Store {
    /// Bounded list of identifiers available in the network inventory.
    pub fn console_nas_ids<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
    ) -> Result<Vec<String>, ConsoleError> {
        self.console_read(auth, |tx, _| registered_switches(tx))
    }

    /// Suggest registered switch and access-point identifiers. Exact filters
    /// may use any registered identifier even when it is not a suggestion.
    pub fn console_access_switches<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
    ) -> Result<Vec<String>, ConsoleError> {
        self.console_read(auth, |tx, access| {
            require_diagnostics(access)?;
            registered_switches(tx)
        })
    }

    /// Page completed decisions by time and registered access equipment with
    /// totals for both outcomes in the same snapshot. The search has no
    /// dependency on endpoint addresses or accounting.
    pub fn console_access_records<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        filter: ConsoleAccessFilter<'_>,
        page: ConsolePage,
    ) -> Result<(Paged<Vec<ConsoleAccessEvent>>, ConsoleAccessSummary), ConsoleError> {
        self.console_read(auth, |tx, access| {
            require_diagnostics(access)?;
            filter.validate()?;
            let (limit, offset) = page.sql()?;
            let denies_only = if filter.denied {
                "AND t.decision GLOB 'reject_*'"
            } else {
                ""
            };
            let rows = list(
                tx,
                &format!(
                    "SELECT {EVENT_COLUMNS} {FROM_TRACES} {EVENT_CONTEXT}
                     WHERE {COMPLETED} AND t.created_at>=?1 AND t.created_at<?2
                         AND {} {denies_only}
                     ORDER BY t.created_at DESC,t.id DESC LIMIT ?4 OFFSET ?5",
                    filter.switch_condition()
                ),
                params![filter.from, filter.before, filter.nas, limit, offset],
                event,
            )?;
            Ok((page.finish(rows), access_summary(tx, filter)?))
        })
    }

    /// Count both outcomes within the requested time and switch bounds,
    /// independently of the result list's denied-only filter.
    pub fn console_access_summary<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        filter: ConsoleAccessFilter<'_>,
    ) -> Result<ConsoleAccessSummary, ConsoleError> {
        self.console_read(auth, |tx, access| {
            require_diagnostics(access)?;
            filter.validate()?;
            Ok(access_summary(tx, filter)?)
        })
    }

    /// Read one completed admission record. Only accepted records with a
    /// verified grant have a device association.
    pub fn console_access_event<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        trace_id: i64,
    ) -> Result<Option<ConsoleAccessEvent>, ConsoleError> {
        self.console_read(auth, |tx, access| {
            require_diagnostics(access)?;
            if trace_id <= 0 {
                return Err(ConsoleError::Invalid);
            }
            Ok(tx
                .query_row(
                    &format!(
                        "SELECT {EVENT_COLUMNS} {FROM_TRACES} {EVENT_CONTEXT}
                         WHERE t.id=?1 AND {COMPLETED}"
                    ),
                    [trace_id],
                    event,
                )
                .optional()?)
        })
    }

    /// Read the latest grant and the latest grant with accounting for one
    /// exact device. A denial without a verified device does not appear here.
    pub fn console_device_access<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        device: &str,
    ) -> Result<ConsoleDeviceAccess, ConsoleError> {
        self.console_read(auth, |tx, access| {
            require_diagnostics(access)?;
            check_text(Some(device))?;
            let latest = device_event(tx, device, false)?;
            let latest_session = match latest.as_ref() {
                Some(event) if event.session.is_some() => latest.clone(),
                Some(_) => device_event(tx, device, true)?,
                None => None,
            };
            Ok(ConsoleDeviceAccess {
                latest,
                latest_session,
            })
        })
    }
}
