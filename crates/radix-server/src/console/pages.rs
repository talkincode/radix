use super::NasPolicyChange;
use super::http::query_value;
use super::ui::{Actor, Chrome, Locale, Preferences, Tone, csrf_field, escape, layout};
use super::{BackTarget, Page};
use radix_store::{
    AuditEvent, ConsoleAccessEvent, ConsoleAccessSummary, ConsoleAudit, ConsoleDevice,
    ConsoleDeviceAccess, ConsoleEnforcement, ConsoleEnrollment, ConsoleNas, ConsoleOverview,
    ConsolePolicy, ConsoleSession, ConsoleUser, OperatorCapability, RevocationReason,
};
use radix_store::{NasPolicyHistoryEntry, NasPolicyList, PolicySnapshot};
use std::{fmt::Write, net::SocketAddr};
use zeroize::Zeroizing;

mod changes;
mod current;
mod inventory;
mod operations;
mod operators;

#[derive(Clone, Copy, Default)]
pub(super) struct Filters<'a> {
    pub(super) owner: Option<&'a str>,
    pub(super) kind: Option<&'a str>,
    pub(super) device: Option<&'a str>,
    pub(super) session: Option<i64>,
    pub(super) nas: Option<&'a str>,
    pub(super) q: Option<&'a str>,
    pub(super) open: Option<&'a str>,
    pub(super) transport: Option<&'a str>,
    pub(super) action: Option<&'a str>,
    pub(super) range: Option<&'a str>,
    pub(super) status: Option<&'a str>,
    pub(super) event: Option<i64>,
    pub(super) from: Option<&'a str>,
    pub(super) to: Option<&'a str>,
    pub(super) limit: Option<u16>,
    pub(super) page: Option<u32>,
    pub(super) snapshot: Option<i64>,
    /// Page of the per-NAS override history on the Policies page, 1-based.
    pub(super) history_page: Option<u32>,
}

impl Filters<'_> {
    pub(super) fn href(&self, page: Page, extra: &[(&str, &str)]) -> String {
        let session = self.session.map(|id| id.to_string());
        let event = self.event.map(|id| id.to_string());
        let limit = self.limit.map(|limit| limit.to_string());
        let number = self.page.map(|number| number.to_string());
        let snapshot = self.snapshot.map(|snapshot| snapshot.to_string());
        let history_page = self.history_page.map(|number| number.to_string());
        let fields = [
            ("owner", self.owner),
            ("kind", self.kind),
            ("device", self.device),
            ("session", session.as_deref()),
            ("nas", self.nas),
            ("q", self.q),
            ("open", self.open),
            ("transport", self.transport),
            ("action", self.action),
            ("range", self.range),
            ("status", self.status),
            ("event", event.as_deref()),
            ("from", self.from),
            ("to", self.to),
            ("limit", limit.as_deref()),
            ("page", number.as_deref()),
            ("snapshot", snapshot.as_deref()),
            ("history_page", history_page.as_deref()),
        ];
        let mut entries: Vec<_> = fields
            .into_iter()
            .filter_map(|(key, value)| value.map(|value| (key, value)))
            .filter(|(key, _)| !extra.iter().any(|(override_key, _)| key == override_key))
            .collect();
        entries.extend_from_slice(extra);
        url(page, &entries)
    }
}

pub(super) struct Pagination {
    pub(super) number: u32,
    pub(super) previous: Option<String>,
    pub(super) next: Option<String>,
}

impl Pagination {
    fn render(&self, locale: Locale, post: bool) -> String {
        if self.previous.is_none() && self.next.is_none() {
            return String::new();
        }
        let control = |target: Option<&str>, direction: &str, number: u32, label: &str| {
            let label = escape(locale.text(label));
            match target {
                None => format!(
                    r#"<span class="rx-button rx-page-unavailable" aria-disabled="true">{label}</span>"#
                ),
                Some(_) if post => format!(
                    r#"<button type="submit" class="rx-button" name="page" value="{number}" data-page-direction="{direction}">{label}</button>"#,
                ),
                Some(href) => format!(
                    r#"<a class="rx-button" href="{}" rel="{direction}">{label}</a>"#,
                    escape(href)
                ),
            }
        };
        let previous = control(
            self.previous.as_deref(),
            "prev",
            self.number.saturating_sub(1),
            "Previous",
        );
        let next = control(
            self.next.as_deref(),
            "next",
            self.number.saturating_add(1),
            "Next",
        );
        let page = match locale {
            Locale::En => format!("Page {}", self.number),
            Locale::Zh => format!("第 {} 页", self.number),
        };
        format!(
            r#"<nav class="rx-pagination" aria-label="{}">{previous}<span class="rx-page-index" aria-current="page">{page}</span>{next}</nav>"#,
            locale.text("Result pages"),
        )
    }
}

pub(super) struct Notice<'a> {
    pub(super) message: &'a str,
    pub(super) tone: Tone,
}

pub(super) struct Context<'a> {
    pub(super) actor: Actor<'a>,
    pub(super) filters: Filters<'a>,
    pub(super) notice: Option<Notice<'a>>,
    pub(super) configured_enrollment: bool,
    pub(super) enrollment_url: Option<&'a str>,
    pub(super) enrollment_loopback_only: bool,
    pub(super) preferences: Preferences,
    pub(super) managed_accounts: bool,
    pub(super) back: Option<&'a BackTarget>,
    pub(super) pagination: Option<&'a Pagination>,
}

impl Context<'_> {
    fn result_limit(&self) -> u16 {
        self.filters.limit.unwrap_or(super::DEFAULT_LIMIT)
    }

    fn allows(&self, capability: OperatorCapability) -> bool {
        self.actor.access.allows(capability)
    }

    fn csrf(&self) -> String {
        csrf_field(self.actor.csrf)
    }

    fn limit_field(&self) -> String {
        self.filters
            .limit
            .map_or_else(String::new, |limit| hidden("limit", &limit.to_string()))
    }

    fn pager(&self) -> String {
        self.pagination.map_or_else(String::new, |page| {
            page.render(self.preferences.locale, false)
        })
    }

    fn drill_to(&self, source: Page, page: Page, selector: (&str, &str)) -> String {
        if source == page {
            if matches!(page, Page::Network | Page::Enforcement) && self.filters.page.is_some() {
                let source_href = self.filters.href(source, &[]);
                let filters = Filters {
                    page: None,
                    ..self.filters
                };
                return filters.href(page, &[selector, ("back", &source_href)]);
            }
            return self.filters.href(page, &[selector]);
        }
        let href = self.filters.href(source, &[]);
        url(page, &[selector, ("back", &href)])
    }

    fn review_fields(&self, page: Page) -> String {
        let csrf = self.csrf();
        let back = hidden("back", &self.filters.href(page, &[]));
        format!("{csrf}{back}")
    }

    fn back_to(&self, page: Page, fallback: &str) -> String {
        let locale = self.preferences.locale;
        match self.back {
            Some(back) => back_link(back.page, &back.href(), locale),
            None => back_link(page, fallback, locale),
        }
    }

    fn page_back(&self, page: Page, data: &PageData) -> Option<String> {
        if matches!(
            data,
            PageData::Review { .. } | PageData::InvitationIssued { .. }
        ) {
            return None;
        }
        if let Some(back) = self.back
            && back.page.allows(self.actor.access)
            && (self.managed_accounts || !matches!(back.page, Page::Operators | Page::Account))
        {
            let href = back.href();
            if href != self.filters.href(page, &[]) {
                return Some(back_link(back.page, &href, self.preferences.locale));
            }
        }
        let mut filters = self.filters;
        let target = match page {
            Page::Owners if filters.owner.take().is_some() => page,
            Page::Devices | Page::Credentials | Page::Policies | Page::Enforcement
                if filters.device.take().is_some() =>
            {
                page
            }
            Page::Sessions if filters.session.take().is_some() => page,
            Page::Network if filters.nas.take().is_some() => page,
            Page::Diagnostics
                if matches!(
                    data,
                    PageData::Diagnostics {
                        results: Some(_),
                        ..
                    }
                ) =>
            {
                filters.limit = None;
                filters.page = None;
                page
            }
            Page::Operators | Page::Account => {
                filters = Filters::default();
                Page::Overview
            }
            _ => return None,
        };
        Some(back_link(
            target,
            &filters.href(target, &[]),
            self.preferences.locale,
        ))
    }
}

#[derive(Clone)]
pub(super) struct ConsoleData {
    pub(super) services: Vec<ConsoleService>,
    pub(super) tls_approval: Option<i64>,
    pub(super) requires_tls_approval: bool,
    pub(super) issuer_ids: Vec<String>,
    pub(super) enrollment_ca_pem: Option<String>,
    pub(super) enrollment_url: Option<String>,
    pub(super) enrollment_loopback_only: bool,
    pub(super) version: &'static str,
}

#[derive(Clone)]
pub(super) struct ConsoleService {
    pub(super) name: &'static str,
    pub(super) binds: Vec<SocketAddr>,
    pub(super) trust: &'static str,
    pub(super) mode: Option<String>,
}

type DeviceChoices = radix_store::Paged<Vec<ConsoleDevice>>;

pub(super) enum PageData {
    Overview {
        overview: ConsoleOverview,
        summary: Option<ConsoleAccessSummary>,
        switches: Vec<String>,
    },
    Owners {
        rows: Vec<ConsoleUser>,
        selected: Option<ConsoleUser>,
        devices: Vec<ConsoleDevice>,
    },
    Devices {
        rows: Vec<ConsoleDevice>,
        users: Vec<ConsoleUser>,
        selected: Option<ConsoleDevice>,
        access: Option<Box<ConsoleDeviceAccess>>,
        latest_session: Option<Box<ConsoleSession>>,
    },
    Sessions {
        rows: Vec<ConsoleSession>,
        selected: Option<ConsoleSession>,
        current: Option<Box<ConsoleDevice>>,
    },
    Network {
        rows: Vec<ConsoleNas>,
        switches: Vec<String>,
    },
    Credentials {
        enrollment: ConsoleEnrollment,
        choices: DeviceChoices,
    },
    Policies {
        policy: Option<ConsolePolicy>,
        choices: DeviceChoices,
        nas_policies: Option<NasPolicyList>,
        nas_history: Vec<NasPolicyHistoryEntry>,
        nas_history_truncated: bool,
    },
    Enforcement {
        evidence: Box<ConsoleEnforcement>,
        choices: DeviceChoices,
    },
    Diagnostics {
        address: String,
        results: Option<Vec<AuditEvent>>,
        /// Registered switch and access-point identifiers suggested for the
        /// optional exact NAS filter.
        switches: Vec<String>,
    },
    AccessRecords {
        rows: Vec<ConsoleAccessEvent>,
        selected: Option<ConsoleAccessEvent>,
        switches: Vec<String>,
        summary: ConsoleAccessSummary,
    },
    Audit(Vec<ConsoleAudit>),
    System(ConsoleData),
    Operators {
        accounts: Vec<radix_store::OperatorAccount>,
    },
    Account {
        account: radix_store::OperatorAccount,
        passkeys: Vec<radix_store::OperatorPasskey>,
        passkeys_enabled: bool,
    },
    Review {
        review: Review,
        confirmation: String,
    },
    InvitationIssued {
        device: String,
        token: Zeroizing<String>,
        ttl_secs: u64,
        self_service: bool,
        replaced_revoked: Option<u64>,
        console_origin: String,
    },
}

pub(super) enum Review {
    Policy {
        device: ConsoleDevice,
        expected_version: i64,
        current_vlan: u16,
        proposed_vlan: u16,
        restore_version: Option<i64>,
    },
    NasPolicy {
        device: ConsoleDevice,
        nas_id: String,
        nas_enabled: bool,
        expected_version: i64,
        current: Option<PolicySnapshot>,
        global_vlan: u16,
        change: NasPolicyChange,
    },
    Invitation {
        device: ConsoleDevice,
        csr_sha256: Option<String>,
        ttl_secs: u64,
        renewal: bool,
        recovery: bool,
    },
    ReplaceCredential {
        device: ConsoleDevice,
        ttl_secs: u64,
    },
    Revocation {
        device: ConsoleDevice,
        reason: RevocationReason,
    },
}

pub(super) fn render(page: Page, data: PageData, context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
    let (title, description) = match page {
        Page::Overview => ("Access overview", ""),
        Page::Owners => (
            "Owners",
            "Manage device owners, inspect their assigned devices, and control account status.",
        ),
        Page::Devices => (
            "Devices",
            "Find devices and check their last sign-in, certificates and assigned network.",
        ),
        Page::Sessions => (
            "Sessions",
            "Inspect accounting bindings and observations for individual grants.",
        ),
        Page::Network => (
            "Network",
            "Registered NAS endpoints and transport observations.",
        ),
        Page::Credentials => (
            "Credentials",
            "Prepare enrollment and inspect certificate and issuer records.",
        ),
        Page::Policies => (
            "Policies",
            "Inspect VLAN policy and revision history for an exact device.",
        ),
        Page::Enforcement => (
            "Enforcement",
            "Review revocations and check whether the affected sessions were disconnected.",
        ),
        Page::Diagnostics if matches!(&data, PageData::Diagnostics { .. }) => (
            "Address history",
            "Find historical access records associated with an observed IP address or network.",
        ),
        Page::Diagnostics => ("Access diagnostics", ""),
        Page::Audit => ("Audit", "Recorded operator actions and their outcomes."),
        Page::System => ("System", "Loaded listeners, TLS policy and host recovery."),
        Page::Operators => (
            "Operators",
            "Manage console operator accounts and their permissions.",
        ),
        Page::Account => (
            "Operator settings",
            "Review your access and manage your sign-in credentials.",
        ),
    };

    let device_heading = match &data {
        PageData::Owners {
            selected: Some(owner),
            ..
        } => Some((owner.username.clone(), owner.id.clone())),
        PageData::Devices {
            selected: Some(device),
            ..
        } => Some((
            inventory::device_name(device, locale).to_owned(),
            inventory::device_type(device, locale).to_owned(),
        )),
        _ => None,
    };
    let restricted =
        matches!(&data, PageData::Account { account, .. } if account.must_change_password);
    let mut body = String::from("<div class=\"rx-stack\">");
    let back = if restricted {
        None
    } else {
        context.page_back(page, &data)
    };
    if let Some(notice) = &context.notice {
        let (label, tone, status) = match notice.tone {
            Tone::Bad => ("Request failed", Tone::Bad, "alert"),
            Tone::Warn => ("Review required", Tone::Warn, "alert"),
            Tone::Good => ("Completed", Tone::Good, "status"),
            Tone::Neutral => ("Notice", Tone::Neutral, "status"),
            Tone::Info => ("Notice", Tone::Info, "status"),
        };
        let _ = write!(
            body,
            "<div class=\"rx-notice rx-stack\" role=\"{status}\"><div>{}</div><p>{}</p></div>",
            locale.badge(label, tone),
            escape(locale.text(notice.message))
        );
    }
    let passkey_script = matches!(&data, PageData::Account { passkeys_enabled: true, account, .. } if !account.must_change_password);
    body.push_str(&match data {
        PageData::Overview {
            overview,
            summary,
            switches,
        } => operations::overview(overview, summary.as_ref(), &switches, context),
        PageData::Owners {
            rows,
            selected,
            devices,
        } => inventory::owners(&rows, selected.as_ref(), &devices, context),
        PageData::Devices {
            rows,
            users,
            selected,
            access,
            latest_session,
        } => inventory::devices(
            &rows,
            &users,
            selected.as_ref(),
            access.as_deref(),
            latest_session.as_deref(),
            context,
        ),
        PageData::Sessions {
            rows,
            selected,
            current,
        } => inventory::sessions(&rows, selected.as_ref(), current.as_deref(), context),
        PageData::Network { rows, switches } => inventory::network(&rows, &switches, context),
        PageData::Credentials {
            enrollment,
            choices,
        } => changes::credentials(&enrollment, &choices, context),
        PageData::Policies {
            policy,
            choices,
            nas_policies,
            nas_history,
            nas_history_truncated,
        } => changes::policies(
            policy.as_ref(),
            &choices,
            nas_policies.as_ref(),
            &nas_history,
            nas_history_truncated,
            context,
        ),
        PageData::Enforcement { evidence, choices } => {
            changes::enforcement(&evidence, &choices, context)
        }
        PageData::Diagnostics {
            address,
            results,
            switches,
        } => operations::diagnostics(&address, results.as_deref(), &switches, context),
        PageData::AccessRecords {
            rows,
            selected,
            switches,
            summary,
        } => operations::access_records(&rows, selected.as_ref(), &switches, &summary, context),
        PageData::Audit(rows) => operations::audit(&rows, context),
        PageData::System(configuration) => operations::system(configuration, locale),
        PageData::Operators { accounts } => operators::operators(&accounts, context),
        PageData::Account {
            account,
            passkeys,
            passkeys_enabled,
        } => operators::account(&account, &passkeys, passkeys_enabled, context),
        PageData::Review {
            review,
            confirmation,
        } => changes::review(review, &confirmation, context),
        PageData::InvitationIssued {
            device,
            token,
            ttl_secs,
            self_service,
            replaced_revoked,
            console_origin,
        } => changes::invitation(
            &device,
            &token,
            ttl_secs,
            self_service,
            replaced_revoked,
            &console_origin,
            context,
        ),
    });
    body.push_str("</div>");
    let (title, description, badges) = match &device_heading {
        Some((name, kind)) => (name.as_str(), "", super::ui::badge(kind, Tone::Neutral)),
        None => (locale.text(title), locale.text(description), String::new()),
    };
    layout(
        page,
        Actor {
            id: context.actor.id,
            display_name: context.actor.display_name,
            access: context.actor.access,
            csrf: context.actor.csrf,
        },
        super::ui::Heading {
            title,
            description,
            badges: &badges,
            back: back.as_deref(),
        },
        &body,
        Chrome {
            preferences: context.preferences,
            managed_accounts: context.managed_accounts,
            passkeys: passkey_script,
            restricted,
        },
    )
}

fn panel(locale: Locale, title: &str, note: &str, contents: &str) -> String {
    let description = if note.is_empty() {
        String::new()
    } else {
        format!("<p>{}</p>", escape(locale.text(note)))
    };
    format!(
        "<section class=\"rx-panel\"><div class=\"rx-panel-head\"><div><h2>{}</h2>{description}</div></div>{contents}</section>",
        escape(locale.text(title))
    )
}

fn table(
    locale: Locale,
    headers: &[&str],
    rows: impl IntoIterator<Item = Vec<String>>,
    empty: &str,
) -> String {
    let mut rows = rows.into_iter().peekable();
    if rows.peek().is_none() {
        return format!("<p class=\"rx-empty\">{}</p>", escape(locale.text(empty)));
    }
    let mut html = format!(
        "<div class=\"rx-table-wrap\" tabindex=\"0\" role=\"region\" aria-label=\"{}\"><table class=\"rx-table\" role=\"table\"><thead role=\"rowgroup\"><tr role=\"row\">",
        locale.text("Table"),
    );
    for label in headers {
        let _ = write!(
            html,
            "<th scope=\"col\" role=\"columnheader\">{}</th>",
            escape(locale.text(label))
        );
    }
    html.push_str("</tr></thead><tbody role=\"rowgroup\">");
    for row in rows {
        html.push_str("<tr role=\"row\">");
        debug_assert_eq!(row.len(), headers.len());
        for (index, (cell, label)) in row.into_iter().zip(headers).enumerate() {
            let (open, close) = if index == 0 {
                ("<th scope=\"row\" role=\"rowheader\">", "</th>")
            } else {
                ("<td role=\"cell\">", "</td>")
            };
            let _ = write!(
                html,
                "{open}<span class=\"rx-mobile-label\" aria-hidden=\"true\">{}</span><div class=\"rx-cell-value\">{cell}</div>{close}",
                escape(locale.text(label))
            );
        }
        html.push_str("</tr>");
    }
    html.push_str("</tbody></table></div>");
    html
}

fn facts(locale: Locale, fields: &[(&str, String)]) -> String {
    let mut html = String::from("<dl class=\"rx-facts\">");
    for (name, value) in fields {
        let _ = write!(
            html,
            "<dt>{}</dt><dd>{value}</dd>",
            escape(locale.text(name))
        );
    }
    html.push_str("</dl>");
    html
}

fn code(value: &str) -> String {
    format!("<code class=\"rx-code\">{}</code>", escape(value))
}

pub(super) fn url(page: Page, entries: &[(&str, &str)]) -> String {
    let mut href = page.path().to_owned();
    for (index, (name, value)) in entries.iter().enumerate() {
        href.push(if index == 0 { '?' } else { '&' });
        href.push_str(name);
        href.push('=');
        href.push_str(&query_value(value));
    }
    href
}

fn link(href: &str, label: &str, class: &str) -> String {
    format!(
        "<a class=\"{class}\" href=\"{}\">{}</a>",
        escape(href),
        escape(label)
    )
}

pub(super) fn back_link(page: Page, href: &str, locale: Locale) -> String {
    let label = locale.text(match page {
        Page::Overview => "Back to overview",
        Page::Owners => "Back to owners",
        Page::Devices => "Back to devices",
        Page::Sessions => "Back to sessions",
        Page::Network => "Back to network",
        Page::Credentials => "Back to credentials",
        Page::Policies => "Back to policies",
        Page::Enforcement => "Back to enforcement",
        Page::Diagnostics => "Back to diagnostics",
        Page::Audit => "Back to audit",
        Page::System => "Back to system",
        Page::Operators => "Back to operators",
        Page::Account => "Back to operator settings",
    });
    format!(
        r#"<a class="rx-button rx-quiet rx-back" href="{}"><span aria-hidden="true">←</span>{}</a>"#,
        escape(href),
        escape(label),
    )
}

fn hidden(name: &str, value: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"{name}\" value=\"{}\">",
        escape(value)
    )
}

fn select(
    locale: Locale,
    name: &str,
    label: &str,
    value: &str,
    options: &[(&str, &str)],
) -> String {
    let mut html = format!(
        "<label class=\"rx-field\"><span>{}</span><select class=\"rx-select\" name=\"{name}\">",
        escape(locale.text(label))
    );
    for (option, label) in options {
        let selected = if *option == value { " selected" } else { "" };
        let _ = write!(
            html,
            "<option value=\"{}\"{selected}>{}</option>",
            escape(option),
            escape(locale.text(label))
        );
    }
    html.push_str("</select></label>");
    html
}

fn transport(value: &str) -> String {
    let label = match value {
        "udp" => "RADIUS/UDP",
        "radsec" => "RadSec",
        other => other,
    };
    escape(label)
}

fn family(locale: Locale, value: u8) -> &'static str {
    match value {
        4 => "IPv4",
        6 => "IPv6",
        _ => locale.text("Unknown"),
    }
}

fn record_time(seconds: i64, locale: Locale) -> String {
    format!(
        r#"<span class="rx-access-time" data-access-time>{} <span data-access-time-zone>UTC</span></span>"#,
        timestamp(locale, seconds),
    )
}

fn timestamp(locale: Locale, seconds: i64) -> String {
    let Some(date_time) = utc_datetime(seconds) else {
        return locale.text("Unknown").to_owned();
    };
    let visible = date_time.replace('T', " ");
    format!("<time datetime=\"{date_time}Z\">{visible}</time>")
}

fn utc_minute(seconds: i64) -> Option<String> {
    utc_datetime(seconds).map(|mut date_time| {
        date_time.truncate(16);
        date_time
    })
}

fn utc_datetime(seconds: i64) -> Option<String> {
    if !(0..=253_402_300_799).contains(&seconds) {
        return None;
    }
    // Convert Unix days to the proleptic Gregorian calendar, using March as
    // the first month so that February's leap day is at the end of each year.
    let days = seconds / 86_400 + 719_468;
    let era = days / 146_097;
    let cycle_day = days % 146_097;
    let cycle_year =
        (cycle_day - cycle_day / 1_460 + cycle_day / 36_524 - cycle_day / 146_096) / 365;
    let year_day = cycle_day - (365 * cycle_year + cycle_year / 4 - cycle_year / 100);
    let march_month = (5 * year_day + 2) / 153;
    let day = year_day - (153 * march_month + 2) / 5 + 1;
    let month = (march_month + 2) % 12 + 1;
    let year = 400 * era + cycle_year + i64::from(month < 3);
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}",
        seconds / 3_600 % 24,
        seconds / 60 % 60,
        seconds % 60
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use radix_store::{ConsoleRole, OperatorAccess, OperatorAccount, OperatorLevel};

    #[test]
    fn timestamps_and_links_keep_exact_values() {
        assert_eq!(
            timestamp(Locale::En, 0),
            "<time datetime=\"1970-01-01T00:00:00Z\">1970-01-01 00:00:00</time>"
        );
        assert!(timestamp(Locale::En, 951_825_601).contains("2000-02-29T12:00:01Z"));
        assert_eq!(
            url(Page::Policies, &[("device", "端口 A&?#")]),
            "/console/policies?device=%E7%AB%AF%E5%8F%A3%20A%26%3F%23"
        );
    }

    #[test]
    fn pager_uses_safe_links_or_post_buttons_and_marks_last_page() {
        let page = Pagination {
            number: 2,
            previous: Some("/console/audit?limit=1&page=1&snapshot=5".into()),
            next: None,
        };
        let links = page.render(Locale::Zh, false);
        assert!(links.contains("第 2 页"));
        assert!(
            links.contains(r#"href="/console/audit?limit=1&amp;page=1&amp;snapshot=5" rel="prev""#)
        );
        assert!(!links.contains(r#"rel="next""#));
        let buttons = page.render(Locale::En, true);
        assert!(buttons.contains(r#"name="page" value="1" data-page-direction="prev""#));
        assert!(!buttons.contains("href="));
    }

    fn chinese_context(access: OperatorAccess) -> Context<'static> {
        Context {
            actor: Actor {
                id: "browser/alice",
                display_name: Some("alice"),
                access,
                csrf: "csrf",
            },
            filters: Filters::default(),
            notice: None,
            configured_enrollment: true,
            enrollment_url: Some("https://127.0.0.1:8443/v1/enroll"),
            enrollment_loopback_only: true,
            preferences: Preferences {
                locale: Locale::Zh,
                theme: super::super::ui::Theme::Light,
            },
            managed_accounts: true,
            back: None,
            pagination: None,
        }
    }

    #[test]
    fn localized_device_page_preserves_record_text_and_viewer_navigation() {
        let html = render(
            Page::Devices,
            PageData::Devices {
                rows: vec![ConsoleDevice {
                    id: "Devices<&>".to_owned(),
                    owner_id: "owner-1".to_owned(),
                    owner_username: "alice".to_owned(),
                    owner_kind: radix_store::UserKind::Employee,
                    owner_department: None,
                    owner_expires_at: None,
                    display_name: None,
                    device_type: None,
                    profile_version: 0,
                    active: true,
                    owner_active: true,
                    vlan: None,
                    policy_version: None,
                    credential_count: 0,
                    revoked_credentials: 0,
                    open_bindings: 0,
                    readiness: radix_store::ConsoleReadiness::NoPolicy,
                    checked_at: 0,
                    disabled_reason: None,
                    disabled_at: None,
                    expired_credentials: 0,
                    pending_credentials: 0,
                    unpinned_credentials: 0,
                    usable_credentials: 0,
                    last_expired_at: None,
                    usable_until: None,
                    next_valid_at: None,
                }],
                users: vec![],
                selected: None,
                access: None,
                latest_session: None,
            },
            &chinese_context(OperatorAccess::default()),
        );
        assert!(html.contains(r#"<html lang="zh-CN" data-theme="light">"#));
        assert!(html.contains("设备清单"));
        assert!(html.contains("Devices&lt;&amp;&gt;"));
        assert!(html.contains("/console/devices?device=Devices%3C%26%3E"));
        assert!(html.contains("<code>alice</code>"));
        assert!(html.contains(r#"href="/console/account""#));
        assert!(html.contains("操作员设置"));
        assert!(!html.contains(r#"href="/console/diagnostics""#));
        assert!(!html.contains(r#"href="/console/audit""#));
        assert!(!html.contains(r#"href="/console/operators""#));
    }

    #[test]
    fn admin_navigation_places_operators_in_sidebar_and_settings_in_header() {
        let html = render(
            Page::Devices,
            PageData::Devices {
                rows: vec![],
                users: vec![],
                selected: None,
                access: None,
                latest_session: None,
            },
            &chinese_context(OperatorAccess::standard(OperatorLevel::Admin)),
        );
        let sidebar = html
            .split("<aside class=\"rx-sidebar\"")
            .nth(1)
            .and_then(|part| part.split("</aside>").next())
            .expect("sidebar markup");
        let header = html
            .split("<header class=\"rx-top\">")
            .nth(1)
            .and_then(|part| part.split("</header>").next())
            .expect("top bar markup");
        assert!(sidebar.contains(r#"href="/console/operators""#));
        let mut previous = 0;
        for label in [
            "接入概览",
            "接入诊断",
            "持有人",
            "终端设备",
            "会话记录",
            "交换机与 AP",
            "证书签发",
            "VLAN 策略",
            "吊销与断网",
            "操作审计",
            "系统状态",
            "管理员账号",
        ] {
            let position = sidebar.find(&format!("<span>{label}</span>")).unwrap();
            assert!(position > previous);
            previous = position;
        }
        assert!(!sidebar.contains(r#"href="/console/account""#));
        assert!(header.contains(r#"href="/console/account""#));
        assert!(header.contains("操作员设置"));
    }

    #[test]
    fn temporary_password_page_hides_passkey_and_operator_actions() {
        let html = render(
            Page::Account,
            PageData::Account {
                account: OperatorAccount {
                    id: "browser/alice".to_owned(),
                    username: "alice".to_owned(),
                    role: ConsoleRole::Admin,
                    access: OperatorAccess::standard(OperatorLevel::Admin),
                    enabled: true,
                    revision: 1,
                    user_handle: [0; 16],
                    must_change_password: true,
                },
                passkeys: vec![],
                passkeys_enabled: true,
            },
            &chinese_context(OperatorAccess::standard(OperatorLevel::Admin)),
        );
        assert!(html.contains("请修改临时密码"));
        assert!(html.contains(r#"action="/console/account/password""#));
        assert!(!html.contains(r#"href="/console/operators""#));
        assert!(!html.contains("data-passkey-register"));
        assert!(!html.contains(r#"src="/console/assets/passkeys.js""#));
    }
}
