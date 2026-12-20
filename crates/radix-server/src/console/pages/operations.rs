use super::*;
use crate::console::AUDIT_RESULTS_ID;

const AUDIT_ACTIONS: &[(&str, &str)] = &[
    ("", "All actions"),
    ("invitation_created", "Invitation created"),
    ("certificate_issued", "Certificate issued"),
    ("certificate_renewed", "Certificate renewed"),
    ("device_disabled", "Device disabled"),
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
];

pub(super) fn overview(overview: ConsoleOverview, context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
    let metrics = [
        (Page::Devices, "Registered devices", overview.device_count),
        (Page::Sessions, "Open bindings", overview.open_bindings),
        (Page::Network, "Registered NAS", overview.nas_count),
        (Page::Enforcement, "Queued revocations", overview.queued_revocations),
    ]
    .into_iter()
    .map(|(page, name, number)| {
        format!(
            "<a class=\"rx-panel rx-metric\" href=\"{}\"><span>{}</span><strong>{number}</strong></a>",
            page.path(), locale.text(name)
        )
    })
    .collect::<String>();
    let decisions = table(
        locale,
        &["Trace", "Decision", "Admission transport", "UTC"],
        overview.decisions.iter().take(8).map(|row| {
            let trace = format!("#{}", row.trace_id);
            let state = if row.decision == "accept" {
                locale.badge("Accepted", Tone::Good)
            } else {
                locale.badge("Denied", Tone::Bad)
            };
            let details = if row.decision.starts_with("reject_") {
                format!(
                    "{state}<br><span class=\"rx-muted\">{}</span>",
                    escape(locale.text(&readable(&row.decision[7..])))
                )
            } else {
                state
            };
            vec![
                code(&trace),
                details,
                format!(
                    "{}<br><span class=\"rx-muted\">{} · {}</span>",
                    code(&row.nas_id),
                    transport(&row.transport),
                    family(locale, row.family)
                ),
                timestamp(locale, row.created_at),
            ]
        }),
        "No admission decisions have been recorded.",
    );
    let search = if context.allows(OperatorCapability::Diagnostics) {
        let link = link(
            Page::Diagnostics.path(),
            locale.text("Search access traces"),
            "rx-button rx-primary",
        );
        format!(r#"<div class="rx-actions">{link}</div>"#)
    } else {
        String::new()
    };
    let summary = decision_summary(&overview.decisions, locale);
    let recent = panel(
        locale,
        "Admission decisions",
        "",
        &format!("<div class=\"rx-stack\">{summary}{decisions}{search}</div>"),
    );

    let evidence = facts(
        locale,
        &[
            (
                "Queued certificate revocations",
                overview.queued_revocations.to_string(),
            ),
            (
                "NAS session removal",
                locale.badge("Unknown", Tone::Neutral),
            ),
            (
                "IPv4 endpoint traffic",
                locale.badge("Unknown", Tone::Neutral),
            ),
            (
                "IPv6 endpoint traffic",
                locale.badge("Unknown", Tone::Neutral),
            ),
        ],
    );
    let open_evidence = link(
        Page::Enforcement.path(),
        locale.text("Review enforcement evidence"),
        "rx-button",
    );
    let status = panel(
        locale,
        "Enforcement evidence",
        "Recorded revocation and live enforcement are checked separately.",
        &format!(
            "<div class=\"rx-stack\">{evidence}<div class=\"rx-actions\">{open_evidence}</div></div>"
        ),
    );
    let activity = if context.allows(OperatorCapability::Audit) {
        let activity = audit_table(overview.audit.iter().take(5), false, locale);
        let open_audit = link(Page::Audit.path(), locale.text("Open audit"), "rx-button");
        panel(
            locale,
            "Recent operator activity",
            "Local audit trail.",
            &format!(
                "<div class=\"rx-stack\">{activity}<div class=\"rx-actions\">{open_audit}</div></div>"
            ),
        )
    } else {
        String::new()
    };
    format!(
        "<div class=\"rx-metrics\">{metrics}</div><div class=\"rx-split\">{recent}{status}</div>{activity}"
    )
}

fn decision_summary(decisions: &[radix_store::ConsoleDecision], locale: Locale) -> String {
    let sample = decisions.len();
    if sample == 0 {
        return String::new();
    }
    let accepted = decisions
        .iter()
        .filter(|entry| entry.decision == "accept")
        .count();
    let denied = sample - accepted;
    let scope = match (locale, sample) {
        (Locale::En, 1) => String::from("Most recent recorded decision"),
        (Locale::En, _) => format!("Latest {sample} recorded decisions"),
        (Locale::Zh, _) => format!("最近 {sample} 条已记录的决策"),
    };
    let (accepted_label, denied_label, fraction) = match locale {
        Locale::En => (
            format!("{accepted} accepted"),
            format!("{denied} denied"),
            format!("{accepted} of {sample}"),
        ),
        Locale::Zh => (
            format!("{accepted} 条准入"),
            format!("{denied} 条拒绝"),
            format!("{sample} 条中有 {accepted} 条准入"),
        ),
    };
    format!(
        r#"<div class="rx-decision-summary">
        <p class="rx-muted">{scope}</p>
        <meter class="rx-decision-meter" min="0" max="{sample}" value="{accepted}" aria-label="{meter}">{fraction}</meter>
        <div class="rx-actions">{}{}</div></div>"#,
        super::super::ui::badge(&accepted_label, Tone::Good),
        super::super::ui::badge(&denied_label, Tone::Bad),
        meter = locale.text("Accepted decisions"),
    )
}

pub(super) fn diagnostics(
    address: &str,
    results: Option<&[AuditEvent]>,
    context: &Context<'_>,
) -> String {
    let locale = context.preferences.locale;
    let limit = context.filters.limit.unwrap_or(20);
    let search = format!(
        r#"<form class="rx-actions" method="post" action="/console/diagnostics">
        {}<label class="rx-field"><span>{address_label}</span><input class="rx-input" type="text" name="address" value="{}" placeholder="2001:db8:10::/64" maxlength="128" spellcheck="false" required></label>
        <label class="rx-field"><span>{limit_label}</span><input class="rx-input" type="number" name="limit" min="1" max="100" value="{limit}" required></label>
        <button class="rx-button rx-primary" type="submit">{submit}</button></form>"#,
        context.csrf(),
        escape(address),
        address_label = locale.text("IP address or CIDR"),
        limit_label = locale.text("Results limit"),
        submit = locale.text("Search traces"),
    );
    let search = panel(
        locale,
        "Trace search",
        "Use a single address or a network-aligned prefix.",
        &search,
    );
    let Some(results) = results else {
        return search;
    };
    let found = match locale {
        Locale::En => format!(
            "{} matching grants returned. An address can occur on multiple devices.",
            results.len()
        ),
        Locale::Zh => format!(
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
                locale.badge("Open", Tone::Info)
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
            r#"<form method="post" action="/console/diagnostics" data-console-submit-once>{}{}{limit}{controls}</form>"#,
            context.csrf(),
            hidden("address", address),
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
    <legend>{time_range}</legend>
    <div class="rx-audit-dates">{from}{to}</div>
    <p class="rx-muted" id="rx-audit-time-hint">{time_hint}</p>
  </fieldset>
  <div class="rx-actions rx-audit-filter-actions">
    <button class="rx-button rx-primary" type="submit">{submit}</button>{reset}
  </div>
</form>"#,
        target = locale.text("Target"),
        limit = audit_page_size(locale, page_size),
        time_range = locale.text("Time range (UTC)"),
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
    let mut headers = vec!["Action", "Target", "Recorded (UTC)"];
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
                timestamp(locale, entry.created_at),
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
