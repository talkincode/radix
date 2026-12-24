use super::*;
use crate::console::AUDIT_RESULTS_ID;

mod access;

pub(super) use access::{access_records, overview};

const AUDIT_ACTIONS: &[(&str, &str)] = &[
    ("", "All actions"),
    ("invitation_created", "Invitation created"),
    ("certificate_issued", "Certificate issued"),
    ("certificate_renewed", "Certificate renewed"),
    ("device_disabled", "Device disabled"),
    ("device_profile_updated", "Device profile updated"),
    ("certificate_revoked", "Certificate revoked"),
    ("policy_set", "Policy updated"),
    ("policy_rolled_back", "Policy rolled back"),
    ("tls_approved", "TLS policy approved"),
    ("operator_bootstrapped", "First operator created"),
    ("operator_recovered", "Operator recovered"),
    ("operator_created", "Operator created"),
    ("operator_access_changed", "Operator access changed"),
    ("operator_password_reset", "Operator password reset"),
    ("operator_password_changed", "Operator password changed"),
    ("operator_passkey_added", "Operator passkey added"),
    ("operator_passkey_removed", "Operator passkey removed"),
    ("operator_signed_in", "Operator signed in"),
    ("local_operator_bootstrapped", "Local operator bootstrapped"),
    ("local_operator_created", "Local operator created"),
    ("local_operator_rotated", "Local operator rotated"),
    ("local_operator_status", "Local operator updated"),
    ("user_created", "Owner created"),
    ("user_profile_updated", "Owner profile updated"),
    ("user_enabled", "Owner enabled"),
    ("user_disabled", "Owner deactivated"),
    ("device_created", "Device provisioned"),
    ("device_reassigned", "Device reassigned"),
    ("credential_replaced", "Credential replaced after loss"),
    ("retention_pruned", "Storage retention pruned"),
    ("enforcement_observed", "Enforcement observation recorded"),
    ("external_event_applied", "External identity event applied"),
];

fn ip_search_form(address: &str, switches: &[String], context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
    let limit = context.filters.limit.unwrap_or(20);
    let nas = context.filters.nas.unwrap_or("");
    let mut options = String::new();
    for switch in switches {
        let value = escape(switch);
        let _ = write!(options, r#"<option value="{value}"></option>"#);
    }
    format!(
        r#"<form class="rx-actions rx-access-ip-form" method="post" action="/console/diagnostics">
        {}<label class="rx-field"><span>{address_label}</span><input class="rx-input" type="text" name="address" value="{}" placeholder="2001:db8:10::/64" maxlength="128" spellcheck="false" required></label>
        <label class="rx-field"><span>{nas_label}</span><input class="rx-input" type="text" name="nas" value="{}" list="trace-switches" placeholder="{nas_placeholder}" maxlength="64" spellcheck="false" autocomplete="off"><datalist id="trace-switches">{options}</datalist></label>
        <label class="rx-field"><span>{limit_label}</span><input class="rx-input" type="number" name="limit" min="1" max="100" value="{limit}" required></label>
        <button class="rx-button rx-primary" type="submit">{submit}</button></form>"#,
        context.csrf(),
        escape(address),
        escape(nas),
        address_label = locale.text("IP address or CIDR"),
        nas_label = locale.text("Switch or access point (optional)"),
        nas_placeholder = locale.text("All switches and APs"),
        limit_label = locale.text("Results limit"),
        submit = locale.text("Search traces"),
    )
}

pub(super) fn diagnostics(
    address: &str,
    results: Option<&[AuditEvent]>,
    switches: &[String],
    context: &Context<'_>,
) -> String {
    let locale = context.preferences.locale;
    let limit = context.filters.limit.unwrap_or(20);
    let nas = context.filters.nas;
    let search = ip_search_form(address, switches, context);
    let search = panel(
        locale,
        "Trace search",
        "Use a single address or a network-aligned prefix.",
        &search,
    );
    let Some(results) = results else {
        return search;
    };
    let found = match (locale, nas) {
        (Locale::En, Some(nas)) => format!(
            "{} matching grants returned for {}. An address can occur on multiple devices.",
            results.len(),
            nas
        ),
        (Locale::Zh, Some(nas)) => format!(
            "在 {} 上找到 {} 条匹配的准入记录。同一地址可能出现在多台设备上。",
            nas,
            results.len()
        ),
        (Locale::En, None) => format!(
            "{} matching grants returned. An address can occur on multiple devices.",
            results.len()
        ),
        (Locale::Zh, None) => format!(
            "找到 {} 条匹配的准入记录。同一地址可能出现在多台设备上。",
            results.len()
        ),
    };
    let grants = table(
        locale,
        &[
            "Trace",
            "Admission transport",
            "Granted policy",
            "Accounting",
            "Inner EAP TLS",
            "Outer RadSec TLS",
        ],
        results.iter().map(|event| {
            let status = if event.closed {
                locale.badge("Closed", Tone::Neutral)
            } else {
                locale.badge("No end recorded", Tone::Neutral)
            };
            let revoked = if event.revoked {
                format!("<br>{}", locale.badge("Credential revoked", Tone::Bad))
            } else {
                String::new()
            };
            vec![
                code(&format!("#{}", event.trace_id)),
                format!(
                    "{}<br><span class=\"rx-muted\">{} · {}</span>",
                    code(&event.nas_id),
                    transport(&event.transport),
                    family(locale, event.family)
                ),
                format!(
                    "VLAN {}<br><span class=\"rx-muted\">{} {}</span>",
                    event.vlan,
                    locale.text("Revision"),
                    event.policy_version
                ),
                format!("{status}{revoked}"),
                handshake(event.tls_version.as_deref(), event.tls_group.as_deref()),
                handshake(
                    event.transport_tls_version.as_deref(),
                    event.transport_tls_group.as_deref(),
                ),
            ]
        }),
        "No stored observations match this address or prefix.",
    );
    let pager = context.pagination.map_or_else(String::new, |page| {
        let controls = page.render(locale, true);
        if controls.is_empty() {
            return String::new();
        }
        format!(
            r#"<form method="post" action="/console/diagnostics" data-console-submit-once>{}{}{nas_scope}{limit}{controls}</form>"#,
            context.csrf(),
            hidden("address", address),
            nas_scope = nas.map_or_else(String::new, |nas| hidden("nas", nas)),
            limit = hidden("limit", &limit.to_string()),
        )
    });
    format!(
        "{search}{}",
        panel(
            locale,
            "Matching grants",
            &found,
            &format!("{grants}{pager}")
        )
    )
}

fn handshake(version: Option<&str>, group: Option<&str>) -> String {
    match (version, group) {
        (Some(version), Some(group)) => format!("{}<br>{}", escape(version), code(group)),
        (Some(version), None) => escape(version),
        (None, Some(group)) => code(group),
        (None, None) => "—".into(),
    }
}

fn time_zone(locale: Locale) -> String {
    format!(
        r#"<label class="rx-field" data-access-zone-field hidden>
            <span>{}</span>
            <select class="rx-select" data-access-zone autocomplete="off"
                data-invalid-time="{}" data-ambiguous-time="{}" data-order="{}">
                <option value="local">{}</option>
                <option value="utc">UTC</option>
            </select>
        </label>"#,
        locale.text("Time zone"),
        escape(locale.text("This local time does not occur. Check the time or use UTC.")),
        escape(locale.text("This local time occurs twice. Use UTC to select the exact time.")),
        escape(locale.text("Choose an end time at or after the start.")),
        locale.text("This device")
    )
}

pub(super) fn audit(rows: &[ConsoleAudit], context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
    let page_size = context.result_limit();
    let actions = select(
        locale,
        "action",
        "Action",
        context.filters.action.unwrap_or(""),
        AUDIT_ACTIONS,
    );
    let q = escape(context.filters.q.unwrap_or(""));
    let filter = format!(
        r#"<form class="rx-audit-filters" method="get" action="/console/audit">
  <div class="rx-audit-criteria">
    {actions}<label class="rx-field"><span>{target}</span><input class="rx-input" name="q" type="search" value="{q}"></label>{limit}
  </div>
  <fieldset class="rx-audit-time" aria-describedby="rx-audit-time-hint">
    <legend>{time_range} <span data-access-utc>(UTC)</span></legend>
    <div class="rx-audit-dates">{from}{to}{zone}</div>
    <p class="rx-muted" id="rx-audit-time-hint">{time_hint}</p>
  </fieldset>
  <div class="rx-actions rx-audit-filter-actions">
    <button class="rx-button rx-primary" type="submit">{submit}</button>{reset}
  </div>
</form>"#,
        target = locale.text("Target"),
        limit = audit_page_size(locale, page_size),
        time_range = locale.text("Time range"),
        zone = time_zone(locale),
        from = audit_time(locale, "from", "From", context.filters.from),
        to = audit_time(locale, "to", "Through", context.filters.to),
        time_hint =
            locale.text("Either bound is optional. The end includes the full selected minute."),
        submit = locale.text("Apply filters"),
        reset = link(
            Page::Audit.path(),
            locale.text("Reset filters"),
            "rx-button rx-quiet"
        ),
    );
    let records = audit_table(rows, true, locale);
    panel(
        locale,
        "Operator events",
        &match locale {
            Locale::En => format!("Showing up to {page_size} matching audit records."),
            Locale::Zh => format!("最多显示 {page_size} 条匹配的审计记录。"),
        },
        &format!(
            "<div class=\"rx-stack\">{filter}<div id=\"{AUDIT_RESULTS_ID}\" tabindex=\"-1\">{records}</div></div>{}",
            context.pager()
        ),
    )
}

fn audit_page_size(locale: Locale, current: u16) -> String {
    let mut sizes = vec![5, 10, 25, 50, 100];
    if let Err(position) = sizes.binary_search(&current) {
        sizes.insert(position, current);
    }
    let sizes: Vec<_> = sizes.iter().map(u16::to_string).collect();
    let options: Vec<_> = sizes
        .iter()
        .map(|size| (size.as_str(), size.as_str()))
        .collect();
    select(
        locale,
        "limit",
        "Records per page",
        &current.to_string(),
        &options,
    )
}

fn audit_time(locale: Locale, name: &str, label: &str, value: Option<&str>) -> String {
    format!(
        r#"<label class="rx-field"><span>{}</span><input class="rx-input" type="datetime-local" name="{name}" value="{}" min="1970-01-01T00:00" max="9999-12-31T23:59" step="60"></label>"#,
        escape(locale.text(label)),
        escape(value.unwrap_or_default()),
    )
}

fn audit_table<'a>(
    rows: impl IntoIterator<Item = &'a ConsoleAudit>,
    details: bool,
    locale: Locale,
) -> String {
    let mut headers = vec![
        "Action",
        "Target",
        if details { "Recorded at" } else { "Time" },
    ];
    if details {
        headers.extend(["Actor", "Detail"]);
    }
    table(
        locale,
        &headers,
        rows.into_iter().map(|entry| {
            let action = AUDIT_ACTIONS
                .iter()
                .find_map(|(id, label)| (*id == entry.action).then_some(*label))
                .map_or_else(|| readable(&entry.action), str::to_owned);
            let mut cells = vec![
                escape(locale.text(&action)),
                code(&entry.target_id),
                record_time(entry.created_at, locale),
            ];
            if details {
                cells.extend([escape(&entry.actor), escape(&entry.reason)]);
            }
            cells
        }),
        "No operator events match this view.",
    )
}

pub(super) fn system(data: ConsoleData, locale: Locale) -> String {
    let services = table(
        locale,
        &[
            "Service",
            "Bind addresses",
            "Trust boundary",
            "Key exchange mode",
        ],
        data.services.iter().map(|service| {
            let binds = if service.name == "EAP-TLS" {
                locale
                    .text("Uses the configured RADIUS transports")
                    .to_owned()
            } else if service.binds.is_empty() {
                locale.text("Disabled").to_owned()
            } else {
                service
                    .binds
                    .iter()
                    .map(|addr| code(&addr.to_string()))
                    .collect::<Vec<_>>()
                    .join("<br>")
            };
            let mode = service
                .mode
                .as_deref()
                .map_or_else(|| String::from("—"), readable);
            vec![
                escape(locale.text(service.name)),
                binds,
                escape(locale.text(service.trust)),
                escape(locale.text(&mode)),
            ]
        }),
        "No listeners are configured.",
    );
    let config = panel(
        locale,
        "Listener configuration",
        "Loaded Radix configuration.",
        &services,
    );
    let issuer = if data.issuer_ids.is_empty() {
        locale.text("No enrollment issuer loaded").to_owned()
    } else {
        data.issuer_ids
            .iter()
            .map(|issuer| code(issuer))
            .collect::<Vec<_>>()
            .join("<br>")
    };
    let policy = facts(
        locale,
        &[
            ("Radix version", code(data.version)),
            (
                "Local TLS approval required",
                locale
                    .text(if data.requires_tls_approval {
                        "Yes"
                    } else {
                        "No"
                    })
                    .to_owned(),
            ),
            (
                "Recorded TLS approval revision",
                data.tls_approval
                    .map_or_else(|| String::from("—"), |version| version.to_string()),
            ),
            ("Loaded enrollment issuer", issuer),
        ],
    );
    let policy = panel(
        locale,
        "TLS and issuer state",
        "Trust and signer changes are reviewed on the administrative host.",
        &policy,
    );
    let recovery = panel(locale,
        "Backup and recovery",
        "",
        &format!(
            r#"<ol class="rx-list"><li>{}</li><li>{}</li><li>{}</li></ol>"#,
            locale.text("Keep an independent management path and a protected local operator credential."),
            locale.text("Check database integrity and compare backup freshness against independent revocation records."),
            locale.text("After recovery, verify the effective revocations and policy revisions before resuming enrollment."),
        ),
    );
    format!("{config}<div class=\"rx-grid\">{policy}{recovery}</div>")
}

fn readable(value: &str) -> String {
    let mut label = value.replace('_', " ");
    if let Some(character) = label.get_mut(0..1) {
        character.make_ascii_uppercase();
    }
    label
}
