use super::*;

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
];

pub(super) fn overview(overview: ConsoleOverview) -> String {
    let metrics = [
        (Page::Devices, "Registered devices", overview.device_count),
        (Page::Sessions, "Open bindings", overview.open_bindings),
        (Page::Network, "Registered NAS", overview.nas_count),
        (Page::Enforcement, "Queued revocations", overview.queued_revocations),
    ]
    .into_iter()
    .map(|(page, name, number)| {
        format!(
            "<a class=\"rx-panel rx-metric\" href=\"{}\"><span>{name}</span><strong>{number}</strong></a>",
            page.path()
        )
    })
    .collect::<String>();
    let decisions = table(
        &["Trace", "Decision", "Admission transport", "UTC"],
        overview.decisions.iter().take(8).map(|row| {
            let trace = format!("#{}", row.trace_id);
            let state = if row.decision == "accept" {
                badge("Accepted", Tone::Good)
            } else {
                badge("Denied", Tone::Bad)
            };
            let details = if row.decision.starts_with("reject_") {
                format!(
                    "{state}<br><span class=\"rx-muted\">{}</span>",
                    escape(&readable(&row.decision[7..]))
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
                    family(row.family)
                ),
                timestamp(row.created_at),
            ]
        }),
        "No admission decisions have been recorded.",
    );
    let search = link(
        Page::Diagnostics.path(),
        "Search access traces",
        "rx-button rx-primary",
    );
    let summary = decision_summary(&overview.decisions);
    let recent = panel(
        "Admission decisions",
        "",
        &format!(
            "<div class=\"rx-stack\">{summary}{decisions}<div class=\"rx-actions\">{search}</div></div>"
        ),
    );

    let evidence = facts(&[
        (
            "Queued certificate revocations",
            overview.queued_revocations.to_string(),
        ),
        ("NAS session removal", badge("Unknown", Tone::Neutral)),
        ("IPv4 endpoint traffic", badge("Unknown", Tone::Neutral)),
        ("IPv6 endpoint traffic", badge("Unknown", Tone::Neutral)),
    ]);
    let open_evidence = link(
        Page::Enforcement.path(),
        "Review enforcement evidence",
        "rx-button",
    );
    let status = panel(
        "Enforcement evidence",
        "Recorded revocation and live enforcement are checked separately.",
        &format!(
            "<div class=\"rx-stack\">{evidence}<div class=\"rx-actions\">{open_evidence}</div></div>"
        ),
    );
    let activity = audit_table(overview.audit.iter().take(5), false);
    let open_audit = link(Page::Audit.path(), "Open audit", "rx-button");
    let activity = panel(
        "Recent operator activity",
        "Local audit trail.",
        &format!(
            "<div class=\"rx-stack\">{activity}<div class=\"rx-actions\">{open_audit}</div></div>"
        ),
    );
    format!(
        "<div class=\"rx-metrics\">{metrics}</div><div class=\"rx-split\">{recent}{status}</div>{activity}"
    )
}

fn decision_summary(decisions: &[radix_store::ConsoleDecision]) -> String {
    let sample = decisions.len();
    if sample == 0 {
        return String::new();
    }
    let accepted = decisions
        .iter()
        .filter(|entry| entry.decision == "accept")
        .count();
    let denied = sample - accepted;
    let scope = if sample == 1 {
        String::from("Most recent recorded decision")
    } else {
        format!("Latest {sample} recorded decisions")
    };
    format!(
        r#"<div class="rx-decision-summary">
        <p class="rx-muted">{scope}</p>
        <meter class="rx-decision-meter" min="0" max="{sample}" value="{accepted}" aria-label="Accepted decisions">{accepted} of {sample}</meter>
        <div class="rx-actions">{}{}</div></div>"#,
        badge(&format!("{accepted} accepted"), Tone::Good),
        badge(&format!("{denied} denied"), Tone::Bad)
    )
}

pub(super) fn diagnostics(
    address: &str,
    results: Option<&[AuditEvent]>,
    context: &Context<'_>,
) -> String {
    let limit = context.filters.limit.unwrap_or(20);
    let search = format!(
        r#"<form class="rx-actions" method="post" action="/console/diagnostics">
        {}<label class="rx-field"><span>IP address or CIDR</span><input class="rx-input" type="text" name="address" value="{}" placeholder="2001:db8:10::/64" maxlength="128" spellcheck="false" required></label>
        <label class="rx-field"><span>Results limit</span><input class="rx-input" type="number" name="limit" min="1" max="100" value="{limit}" required></label>
        <button class="rx-button rx-primary" type="submit">Search traces</button></form>"#,
        context.csrf(),
        escape(address)
    );
    let search = panel(
        "Trace search",
        "Use a single address or a network-aligned prefix.",
        &search,
    );
    let Some(results) = results else {
        return search;
    };
    let found = format!(
        "{} matching grants returned. An address can occur on multiple devices.",
        results.len()
    );
    let grants = table(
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
                badge("Closed", Tone::Neutral)
            } else {
                badge("Open", Tone::Info)
            };
            let revoked = if event.revoked {
                format!("<br>{}", badge("Credential revoked", Tone::Bad))
            } else {
                String::new()
            };
            vec![
                code(&format!("#{}", event.trace_id)),
                format!(
                    "{}<br><span class=\"rx-muted\">{} · {}</span>",
                    code(&event.nas_id),
                    transport(&event.transport),
                    family(event.family)
                ),
                format!(
                    "VLAN {}<br><span class=\"rx-muted\">Revision {}</span>",
                    event.vlan, event.policy_version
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
    format!("{search}{}", panel("Matching grants", &found, &grants))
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
    let actions = select(
        "action",
        "Action",
        context.filters.action.unwrap_or(""),
        AUDIT_ACTIONS,
    );
    let q = escape(context.filters.q.unwrap_or(""));
    let filter = format!(
        r#"<form class="rx-actions" method="get" action="/console/audit">
        {actions}<label class="rx-field"><span>Target</span><input class="rx-input" name="q" type="search" value="{q}"></label>
        <button class="rx-button" type="submit">Filter</button></form>"#,
    );
    let records = audit_table(rows, true);
    panel(
        "Operator events",
        &format!(
            "Showing up to {} matching audit records.",
            context.result_limit()
        ),
        &format!("<div class=\"rx-stack\">{filter}{records}</div>"),
    )
}

fn audit_table<'a>(rows: impl IntoIterator<Item = &'a ConsoleAudit>, details: bool) -> String {
    let mut headers = vec!["Action", "Target", "Recorded (UTC)"];
    if details {
        headers.extend(["Actor", "Detail"]);
    }
    table(
        &headers,
        rows.into_iter().map(|entry| {
            let action = AUDIT_ACTIONS
                .iter()
                .find_map(|(id, label)| (*id == entry.action).then_some(*label))
                .map_or_else(|| readable(&entry.action), str::to_owned);
            let mut cells = vec![
                escape(&action),
                code(&entry.target_id),
                timestamp(entry.created_at),
            ];
            if details {
                cells.extend([escape(&entry.actor), escape(&entry.reason)]);
            }
            cells
        }),
        "No operator events match this view.",
    )
}

pub(super) fn system(data: ConsoleData) -> String {
    let services = table(
        &[
            "Service",
            "Bind addresses",
            "Trust boundary",
            "Key exchange mode",
        ],
        data.services.iter().map(|service| {
            let binds = if service.name == "EAP-TLS" {
                String::from("Uses the configured RADIUS transports")
            } else if service.binds.is_empty() {
                String::from("Disabled")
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
                escape(service.name),
                binds,
                escape(service.trust),
                escape(&mode),
            ]
        }),
        "No listeners are configured.",
    );
    let config = panel(
        "Listener configuration",
        "Loaded Radix configuration.",
        &services,
    );
    let issuer = if data.issuer_ids.is_empty() {
        String::from("No enrollment issuer loaded")
    } else {
        data.issuer_ids
            .iter()
            .map(|issuer| code(issuer))
            .collect::<Vec<_>>()
            .join("<br>")
    };
    let policy = facts(&[
        ("Radix version", code(data.version)),
        (
            "Local TLS approval required",
            if data.requires_tls_approval {
                "Yes"
            } else {
                "No"
            }
            .to_owned(),
        ),
        (
            "Recorded TLS approval revision",
            data.tls_approval
                .map_or_else(|| String::from("—"), |version| version.to_string()),
        ),
        ("Loaded enrollment issuer", issuer),
    ]);
    let policy = panel(
        "TLS and issuer state",
        "Trust and signer changes are reviewed on the administrative host.",
        &policy,
    );
    let recovery = panel(
        "Backup and recovery",
        "",
        r#"<ol class="rx-list"><li>Keep an independent management path and a protected local operator credential.</li>
        <li>Check database integrity and compare backup freshness against independent revocation records.</li>
        <li>After recovery, verify the effective revocations and policy revisions before resuming enrollment.</li></ol>"#,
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
