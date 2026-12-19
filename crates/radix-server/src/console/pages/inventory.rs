use super::*;

pub(super) fn devices(
    rows: &[ConsoleDevice],
    selected: Option<&ConsoleDevice>,
    context: &Context<'_>,
) -> String {
    let filter = search_form(Page::Devices, "Device ID", context.filters.q.unwrap_or(""));
    let details = selected.map(device_details).unwrap_or_default();
    let records = table(
        &[
            "Device",
            "Status",
            "Configured VLAN",
            "Credentials",
            "Open bindings",
        ],
        rows.iter().map(|device| {
            let href = url(Page::Devices, &[("device", &device.id)]);
            vec![
                link(&href, &device.id, "rx-code"),
                device_status(device),
                device
                    .vlan
                    .map_or_else(|| "—".into(), |vlan| vlan.to_string()),
                device.credential_count.to_string(),
                device.open_bindings.to_string(),
            ]
        }),
        "No devices match this filter.",
    );
    let list = panel(
        "Device inventory",
        &format!("Showing up to {} matching devices.", context.result_limit()),
        &format!("{filter}{records}"),
    );
    format!("{details}{list}")
}

fn device_status(device: &ConsoleDevice) -> String {
    if !device.active {
        badge("Disabled", Tone::Bad)
    } else if !device.owner_active {
        badge("Owner disabled", Tone::Warn)
    } else if device.credential_count == 0 {
        badge("Awaiting credentials", Tone::Neutral)
    } else {
        badge("Active", Tone::Good)
    }
}

fn device_details(device: &ConsoleDevice) -> String {
    let policy = device.vlan.zip(device.policy_version).map_or_else(
        || String::from("Unavailable"),
        |(vlan, revision)| format!("VLAN {vlan} · Revision {revision}"),
    );
    let records = facts(&[
        ("Device ID", code(&device.id)),
        ("Status", device_status(device)),
        ("Configured policy record", policy),
        ("Certificate records", device.credential_count.to_string()),
        (
            "Revoked certificates",
            device.revoked_credentials.to_string(),
        ),
        ("Open accounting bindings", device.open_bindings.to_string()),
    ]);
    let actions = [
        (Page::Sessions, "View sessions"),
        (Page::Policies, "View policy"),
        (Page::Credentials, "View credentials"),
        (Page::Enforcement, "View enforcement"),
    ]
    .into_iter()
    .map(|(page, label)| link(&url(page, &[("device", &device.id)]), label, "rx-button"))
    .collect::<String>();
    panel(
        "Device details",
        "Policy and certificate records describe this exact device.",
        &format!(
            "<div class=\"rx-stack\">{records}<div class=\"rx-actions\">{actions}</div></div>"
        ),
    )
}

pub(super) fn sessions(
    rows: &[ConsoleSession],
    selected: Option<&ConsoleSession>,
    context: &Context<'_>,
) -> String {
    let query = format!(
        "<label class=\"rx-field\"><span>Device or NAS</span><input class=\"rx-input\" type=\"search\" name=\"q\" value=\"{}\"></label>",
        escape(context.filters.q.unwrap_or(""))
    );
    let state = select(
        "open",
        "Binding state",
        context.filters.open.unwrap_or(""),
        &[("", "All bindings"), ("open", "Open"), ("closed", "Closed")],
    );
    let transport_filter = select(
        "transport",
        "Admission transport",
        context.filters.transport.unwrap_or(""),
        &[
            ("", "All transports"),
            ("udp", "RADIUS/UDP"),
            ("radsec", "RadSec"),
        ],
    );
    let mut scope = String::new();
    let mut keys = String::new();
    for (name, label, value) in [
        ("device", "Device", context.filters.device),
        ("nas", "NAS", context.filters.nas),
    ] {
        if let Some(value) = value {
            let _ = write!(scope, "<span>{label} {}</span>", code(value));
            keys.push_str(&hidden(name, value));
        }
    }
    if context.filters.session.is_some() {
        scope.push_str("<span>Viewing a selected trace</span>");
    }
    if !scope.is_empty() {
        let clear = link(Page::Sessions.path(), "Clear scope", "rx-button rx-quiet");
        scope = format!("<div class=\"rx-actions\">{scope}{clear}</div>");
    }
    let filter = format!(
        "<div class=\"rx-stack\">{scope}<form class=\"rx-actions\" method=\"get\" action=\"{}\">{keys}{query}{state}{transport_filter}<button class=\"rx-button\" type=\"submit\">Filter</button></form></div>",
        Page::Sessions.path()
    );
    let info = selected.map_or_else(String::new, session_details);
    let records = table(
        &[
            "Trace",
            "Device",
            "Admission transport",
            "Binding",
            "Granted VLAN",
            "Grant time (UTC)",
        ],
        rows.iter().map(|session| {
            let trace_id = session.trace_id.to_string();
            vec![
                link(
                    &url(Page::Sessions, &[("session", &trace_id)]),
                    &format!("#{trace_id}"),
                    "rx-code",
                ),
                link(
                    &url(Page::Devices, &[("device", &session.device_id)]),
                    &session.device_id,
                    "rx-code",
                ),
                format!(
                    "{}<br><span class=\"rx-muted\">{} · {}</span>",
                    code(&session.nas_id),
                    transport(&session.transport),
                    family(session.family)
                ),
                binding(session),
                session.vlan.to_string(),
                timestamp(session.issued_at),
            ]
        }),
        "No accounting bindings match this filter.",
    );
    let list = panel(
        "Accounting bindings",
        &format!(
            "Showing up to {} matching bindings. Admission and accounting may use different transports.",
            context.result_limit()
        ),
        &format!("<div class=\"rx-stack\">{filter}{records}</div>"),
    );
    format!("{info}{list}")
}

fn binding(session: &ConsoleSession) -> String {
    if session.closed_at.is_some() {
        badge("Closed", Tone::Neutral)
    } else {
        badge("Open", Tone::Info)
    }
}

fn session_details(session: &ConsoleSession) -> String {
    let trace_id = format!("#{}", session.trace_id);
    let device = link(
        &url(Page::Devices, &[("device", &session.device_id)]),
        &session.device_id,
        "rx-code",
    );
    let mut fields = vec![
        ("Trace", code(&trace_id)),
        ("Device", device),
        ("NAS", code(&session.nas_id)),
        (
            "Admission transport",
            format!(
                "{} · {}",
                transport(&session.transport),
                family(session.family)
            ),
        ),
        ("Accounting", binding(session)),
        (
            "Granted policy",
            format!(
                "VLAN {} · Revision {}",
                session.vlan, session.policy_version
            ),
        ),
        (
            "Credential recorded revoked",
            if session.revoked { "Yes" } else { "No" }.to_owned(),
        ),
        ("Grant time (UTC)", timestamp(session.issued_at)),
    ];
    if let Some(closed) = session.closed_at {
        fields.push(("Binding closure (UTC)", timestamp(closed)));
    }
    let notes = facts(&fields);
    let addresses = table(
        &[
            "Observed range",
            "Source",
            "First seen (UTC)",
            "Last seen (UTC)",
            "Expiry (UTC)",
        ],
        session.addresses.iter().map(|address| {
            vec![
                code(&format!("{}/{}", address.address, address.prefix)),
                escape(&address.source),
                timestamp(address.first_seen),
                timestamp(address.last_seen),
                address
                    .expires_at
                    .map_or_else(|| String::from("—"), timestamp),
            ]
        }),
        "This binding has no recorded address observations.",
    );
    let availability = if session.addresses_truncated {
        "<p class=\"rx-muted\">Additional address observations exist for this binding.</p>"
    } else {
        ""
    };
    let evidence = link(
        &url(Page::Enforcement, &[("device", &session.device_id)]),
        "View enforcement evidence",
        "rx-button",
    );
    panel(
        "Session details",
        "An accounting binding records the grant and observations reported by the NAS.",
        &format!(
            "<div class=\"rx-stack\">{notes}<h3>Address observations</h3>{addresses}{availability}<div class=\"rx-actions\">{evidence}</div></div>"
        ),
    )
}

pub(super) fn network(rows: &[ConsoleNas], context: &Context<'_>) -> String {
    let selected = context
        .filters
        .nas
        .and_then(|id| rows.iter().find(|nas| nas.id == id));
    let details = selected.map(nas_details).unwrap_or_default();
    let records = table(
        &[
            "NAS",
            "Registration",
            "Registered endpoints",
            "Latest observation (UTC)",
        ],
        rows.iter().map(|nas| {
            vec![
                link(&url(Page::Network, &[("nas", &nas.id)]), &nas.id, "rx-code"),
                nas_registration(nas),
                format!(
                    "{}{}",
                    nas.endpoints.len(),
                    if nas.endpoints_truncated { "+" } else { "" }
                ),
                nas.observations
                    .iter()
                    .map(|entry| entry.last_at)
                    .max()
                    .map_or_else(|| String::from("Unknown"), timestamp),
            ]
        }),
        "No registered NAS records match this view.",
    );
    let nas = context.filters.nas.unwrap_or("");
    let clear = if nas.is_empty() {
        String::new()
    } else {
        link(Page::Network.path(), "Show all NAS", "rx-button rx-quiet")
    };
    let filter = format!(
        r#"<form class="rx-actions" method="get" action="/console/network">
        <label class="rx-field"><span>Exact NAS ID</span><input name="nas" class="rx-input" value="{}" spellcheck="false"></label>
        <button type="submit" class="rx-button">Find NAS</button>{clear}</form>"#,
        escape(nas)
    );
    let list = panel(
        "Network access servers",
        "Registration and observations are scoped to each NAS.",
        &format!("<div class=\"rx-stack\">{filter}{records}</div>"),
    );
    format!("{details}{list}")
}

fn nas_registration(nas: &ConsoleNas) -> String {
    if nas.enabled {
        badge("Enabled", Tone::Good)
    } else {
        badge("Disabled", Tone::Neutral)
    }
}

fn nas_details(nas: &ConsoleNas) -> String {
    let endpoints = table(
        &["Endpoint", "Purpose", "Transport", "Registration"],
        nas.endpoints.iter().map(|endpoint| {
            let address = match endpoint.address {
                std::net::IpAddr::V4(ip) if endpoint.port > 0 => format!("{ip}:{}", endpoint.port),
                std::net::IpAddr::V6(ip) if endpoint.port > 0 && endpoint.scope > 0 => {
                    format!("[{ip}%{}]:{}", endpoint.scope, endpoint.port)
                }
                std::net::IpAddr::V6(ip) if endpoint.port > 0 => {
                    format!("[{ip}]:{}", endpoint.port)
                }
                std::net::IpAddr::V6(ip) if endpoint.scope > 0 => {
                    format!("{ip}%{}", endpoint.scope)
                }
                ip => ip.to_string(),
            };
            vec![
                code(&address),
                escape(&endpoint.purpose),
                transport(&endpoint.transport),
                if endpoint.enabled {
                    badge("Enabled", Tone::Good)
                } else {
                    badge("Disabled", Tone::Neutral)
                },
            ]
        }),
        "No address endpoints are registered for this NAS.",
    );
    let more = if nas.endpoints_truncated {
        "<p class=\"rx-muted\">Additional endpoints are registered for this NAS.</p>"
    } else {
        ""
    };
    let observations = table(
        &["NAS transport family", "Transport", "Last seen (UTC)"],
        nas.observations.iter().map(|observation| {
            vec![
                family(observation.family).to_owned(),
                transport(&observation.transport),
                timestamp(observation.last_at),
            ]
        }),
        "No transport observations are recorded.",
    );
    let related = link(
        &url(Page::Sessions, &[("nas", &nas.id)]),
        "View NAS sessions",
        "rx-button",
    );
    panel(
        "NAS details",
        "Transport observations record activity on the Radix-to-NAS link.",
        &format!(
            "<div class=\"rx-stack\">{}<h3>Registered endpoints</h3>{endpoints}{more}<h3>Observed transports</h3>{observations}<div class=\"rx-actions\">{related}</div></div>",
            facts(&[
                ("NAS", code(&nas.id)),
                ("Registration", nas_registration(nas))
            ]),
        ),
    )
}

fn search_form(page: Page, label: &str, value: &str) -> String {
    format!(
        "<form class=\"rx-actions\" method=\"get\" action=\"{}\"><label class=\"rx-field\"><span>{}</span><input class=\"rx-input\" type=\"search\" name=\"q\" value=\"{}\"></label><button class=\"rx-button\" type=\"submit\">Filter</button></form>",
        page.path(),
        escape(label),
        escape(value)
    )
}
