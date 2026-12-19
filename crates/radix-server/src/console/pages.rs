use super::Page;
use super::ui::{Actor, Tone, badge, csrf_field, escape, layout};
use radix_store::{
    AuditEvent, ConsoleAudit, ConsoleDevice, ConsoleEnforcement, ConsoleEnrollment, ConsoleNas,
    ConsoleOverview, ConsolePolicy, ConsoleSession, RevocationReason,
};
use std::{fmt::Write, net::SocketAddr};
use zeroize::Zeroizing;

mod changes;
mod inventory;
mod operations;

#[derive(Default)]
pub(super) struct Filters<'a> {
    pub(super) device: Option<&'a str>,
    pub(super) session: Option<i64>,
    pub(super) nas: Option<&'a str>,
    pub(super) q: Option<&'a str>,
    pub(super) open: Option<&'a str>,
    pub(super) transport: Option<&'a str>,
    pub(super) action: Option<&'a str>,
    pub(super) limit: Option<u16>,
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
}

impl Context<'_> {
    fn result_limit(&self) -> u16 {
        self.filters.limit.unwrap_or(super::DEFAULT_LIMIT)
    }

    fn admin(&self) -> bool {
        self.actor.role == "admin"
    }

    fn csrf(&self) -> String {
        csrf_field(self.actor.csrf)
    }
}

#[derive(Clone)]
pub(super) struct ConsoleData {
    pub(super) services: Vec<ConsoleService>,
    pub(super) tls_approval: Option<i64>,
    pub(super) requires_tls_approval: bool,
    pub(super) issuer_ids: Vec<String>,
    pub(super) version: &'static str,
}

#[derive(Clone)]
pub(super) struct ConsoleService {
    pub(super) name: &'static str,
    pub(super) binds: Vec<SocketAddr>,
    pub(super) trust: &'static str,
    pub(super) mode: Option<String>,
}

pub(super) enum PageData {
    Overview(ConsoleOverview),
    Devices {
        rows: Vec<ConsoleDevice>,
        selected: Option<ConsoleDevice>,
    },
    Sessions {
        rows: Vec<ConsoleSession>,
        selected: Option<ConsoleSession>,
    },
    Network(Vec<ConsoleNas>),
    Credentials(ConsoleEnrollment),
    Policies {
        policy: Option<ConsolePolicy>,
    },
    Enforcement {
        evidence: ConsoleEnforcement,
        device: Option<ConsoleDevice>,
    },
    Diagnostics {
        address: String,
        results: Option<Vec<AuditEvent>>,
    },
    Audit(Vec<ConsoleAudit>),
    System(ConsoleData),
    Review {
        review: Review,
        confirmation: String,
    },
    InvitationIssued {
        device: String,
        token: Zeroizing<String>,
        ttl_secs: u64,
    },
}

pub(super) enum Review {
    Policy {
        device: String,
        expected_version: i64,
        current_vlan: u16,
        proposed_vlan: u16,
        restore_version: Option<i64>,
    },
    Invitation {
        device: String,
        csr_sha256: String,
        ttl_secs: u64,
        renewal: bool,
    },
    Revocation {
        device: String,
        reason: RevocationReason,
    },
}

pub(super) fn render(page: Page, data: PageData, context: &Context<'_>) -> String {
    let (title, description) = match page {
        Page::Overview => (
            "Access overview",
            "Admission decisions, session accounting, and local enforcement evidence.",
        ),
        Page::Devices => (
            "Devices",
            "Find provisioned devices and inspect credentials and assigned access.",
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
            "Review local revocations and the evidence still needed to confirm live enforcement.",
        ),
        Page::Diagnostics => (
            "Access diagnostics",
            "Search redacted historical grants by observed IPv4, IPv6 or CIDR.",
        ),
        Page::Audit => ("Audit", "Recorded operator actions and their outcomes."),
        Page::System => ("System", "Loaded listeners, TLS policy and host recovery."),
    };

    let mut body = String::from("<div class=\"rx-stack\">");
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
            badge(label, tone),
            escape(notice.message)
        );
    }
    body.push_str(&match data {
        PageData::Overview(overview) => operations::overview(overview),
        PageData::Devices { rows, selected } => {
            inventory::devices(&rows, selected.as_ref(), context)
        }
        PageData::Sessions { rows, selected } => {
            inventory::sessions(&rows, selected.as_ref(), context)
        }
        PageData::Network(rows) => inventory::network(&rows, context),
        PageData::Credentials(enrollment) => changes::credentials(&enrollment, context),
        PageData::Policies { policy } => changes::policies(policy.as_ref(), context),
        PageData::Enforcement { evidence, device } => {
            changes::enforcement(&evidence, device.as_ref(), context)
        }
        PageData::Diagnostics { address, results } => {
            operations::diagnostics(&address, results.as_deref(), context)
        }
        PageData::Audit(rows) => operations::audit(&rows, context),
        PageData::System(configuration) => operations::system(configuration),
        PageData::Review {
            review,
            confirmation,
        } => changes::review(review, &confirmation, context),
        PageData::InvitationIssued {
            device,
            token,
            ttl_secs,
        } => changes::invitation(&device, &token, ttl_secs),
    });
    body.push_str("</div>");
    layout(
        page,
        Actor {
            id: context.actor.id,
            role: context.actor.role,
            csrf: context.actor.csrf,
        },
        title,
        description,
        &body,
    )
}

fn panel(title: &str, note: &str, contents: &str) -> String {
    let description = if note.is_empty() {
        String::new()
    } else {
        format!("<p>{}</p>", escape(note))
    };
    format!(
        "<section class=\"rx-panel\"><div class=\"rx-panel-head\"><div><h2>{}</h2>{description}</div></div>{contents}</section>",
        escape(title)
    )
}

fn table(headers: &[&str], rows: impl IntoIterator<Item = Vec<String>>, empty: &str) -> String {
    let mut rows = rows.into_iter().peekable();
    if rows.peek().is_none() {
        return format!("<p class=\"rx-empty\">{}</p>", escape(empty));
    }
    let mut html = String::from(
        "<div class=\"rx-table-wrap\" tabindex=\"0\" role=\"region\" aria-label=\"Table\"><table class=\"rx-table\" role=\"table\"><thead role=\"rowgroup\"><tr role=\"row\">",
    );
    for label in headers {
        let _ = write!(
            html,
            "<th scope=\"col\" role=\"columnheader\">{}</th>",
            escape(label)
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
                escape(label)
            );
        }
        html.push_str("</tr>");
    }
    html.push_str("</tbody></table></div>");
    html
}

fn facts(fields: &[(&str, String)]) -> String {
    let mut html = String::from("<dl class=\"rx-facts\">");
    for (name, value) in fields {
        let _ = write!(html, "<dt>{}</dt><dd>{value}</dd>", escape(name));
    }
    html.push_str("</dl>");
    html
}

fn code(value: &str) -> String {
    format!("<code class=\"rx-code\">{}</code>", escape(value))
}

fn url(page: Page, entries: &[(&str, &str)]) -> String {
    let mut href = page.path().to_owned();
    for (index, (name, value)) in entries.iter().enumerate() {
        href.push(if index == 0 { '?' } else { '&' });
        href.push_str(name);
        href.push('=');
        for byte in value.bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
                href.push(char::from(byte));
            } else {
                let _ = write!(href, "%{byte:02X}");
            }
        }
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

fn hidden(name: &str, value: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"{name}\" value=\"{}\">",
        escape(value)
    )
}

fn select(name: &str, label: &str, value: &str, options: &[(&str, &str)]) -> String {
    let mut html = format!(
        "<label class=\"rx-field\"><span>{}</span><select class=\"rx-select\" name=\"{name}\">",
        escape(label)
    );
    for (option, label) in options {
        let selected = if *option == value { " selected" } else { "" };
        let _ = write!(
            html,
            "<option value=\"{}\"{selected}>{}</option>",
            escape(option),
            escape(label)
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

fn family(value: u8) -> &'static str {
    match value {
        4 => "IPv4",
        6 => "IPv6",
        _ => "Unknown",
    }
}

fn timestamp(seconds: i64) -> String {
    if !(0..=253_402_300_799).contains(&seconds) {
        return String::from("Unknown");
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
    let date = format!("{year:04}-{month:02}-{day:02}");
    let time = format!(
        "{:02}:{:02}:{:02}",
        seconds / 3_600 % 24,
        seconds / 60 % 60,
        seconds % 60
    );
    format!("<time datetime=\"{date}T{time}Z\">{date} {time}</time>")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_and_links_keep_exact_values() {
        assert_eq!(
            timestamp(0),
            "<time datetime=\"1970-01-01T00:00:00Z\">1970-01-01 00:00:00</time>"
        );
        assert!(timestamp(951_825_601).contains("2000-02-29T12:00:01Z"));
        assert_eq!(
            url(Page::Policies, &[("device", "端口 A&?#")]),
            "/console/policies?device=%E7%AB%AF%E5%8F%A3%20A%26%3F%23"
        );
    }
}
