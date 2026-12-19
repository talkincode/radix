use super::*;

pub(super) fn devices(
    rows: &[ConsoleDevice],
    selected: Option<&ConsoleDevice>,
    context: &Context<'_>,
) -> String {
    let locale = context.preferences.locale;
    let filter = search_form(
        locale,
        Page::Devices,
        "Device ID",
        context.filters.q.unwrap_or(""),
        &context.limit_field(),
    );
    let details = selected
        .map(|device| device_details(device, context))
        .unwrap_or_default();
    let records = table(
        locale,
        &[
            "Device",
            "Status",
            "Configured VLAN",
            "Credentials",
            "Open bindings",
        ],
        rows.iter().map(|device| {
            let href = context.drill_to(Page::Devices, Page::Devices, ("device", &device.id));
            vec![
                link(&href, &device.id, "rx-code"),
                device_status(device, locale),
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
        locale,
        "Device inventory",
        &match locale {
            Locale::En => format!("Showing up to {} matching devices.", context.result_limit()),
            Locale::Zh => format!("最多显示 {} 台匹配的设备。", context.result_limit()),
        },
        &format!("{filter}{records}{}", context.pager()),
    );
    format!("{details}{list}")
}

fn device_status(device: &ConsoleDevice, locale: Locale) -> String {
    if !device.active {
        locale.badge("Disabled", Tone::Bad)
    } else if !device.owner_active {
        locale.badge("Owner disabled", Tone::Warn)
    } else if device.credential_count == 0 {
        locale.badge("Awaiting credentials", Tone::Neutral)
    } else {
        locale.badge("Active", Tone::Good)
    }
}

fn device_details(device: &ConsoleDevice, context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
    let policy = device.vlan.zip(device.policy_version).map_or_else(
        || locale.text("Unavailable").to_owned(),
        |(vlan, revision)| format!("VLAN {vlan} · {} {revision}", locale.text("Revision")),
    );
    let records = facts(
        locale,
        &[
            ("Device ID", code(&device.id)),
            ("Status", device_status(device, locale)),
            ("Configured policy record", policy),
            ("Certificate records", device.credential_count.to_string()),
            (
                "Revoked certificates",
                device.revoked_credentials.to_string(),
            ),
            ("Open accounting bindings", device.open_bindings.to_string()),
        ],
    );
    let actions = [
        (Page::Sessions, "View sessions"),
        (Page::Policies, "View policy"),
        (Page::Credentials, "View credentials"),
        (Page::Enforcement, "View enforcement"),
    ]
    .into_iter()
    .map(|(page, label)| {
        link(
            &context.drill_to(Page::Devices, page, ("device", &device.id)),
            locale.text(label),
            "rx-button",
        )
    })
    .collect::<String>();
    panel(
        locale,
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
    let locale = context.preferences.locale;
    let query = format!(
        "<label class=\"rx-field\"><span>{}</span><input class=\"rx-input\" type=\"search\" name=\"q\" value=\"{}\"></label>",
        locale.text("Device or NAS"),
        escape(context.filters.q.unwrap_or(""))
    );
    let state = select(
        locale,
        "open",
        "Binding state",
        context.filters.open.unwrap_or(""),
        &[("", "All bindings"), ("open", "Open"), ("closed", "Closed")],
    );
    let transport_filter = select(
        locale,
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
    let mut keys = context.limit_field();
    for (name, label, value) in [
        ("device", "Device", context.filters.device),
        ("nas", "NAS", context.filters.nas),
    ] {
        if let Some(value) = value {
            let _ = write!(scope, "<span>{} {}</span>", locale.text(label), code(value));
            keys.push_str(&hidden(name, value));
        }
    }
    if context.filters.session.is_some() {
        let _ = write!(
            scope,
            "<span>{}</span>",
            locale.text("Viewing a selected trace")
        );
    }
    if !scope.is_empty() {
        let clear = link(
            Page::Sessions.path(),
            locale.text("Clear scope"),
            "rx-button rx-quiet",
        );
        scope = format!("<div class=\"rx-actions\">{scope}{clear}</div>");
    }
    let filter = format!(
        "<div class=\"rx-stack\">{scope}<form class=\"rx-actions\" method=\"get\" action=\"{}\">{keys}{query}{state}{transport_filter}<button class=\"rx-button\" type=\"submit\">{}</button></form></div>",
        Page::Sessions.path(),
        locale.text("Filter")
    );
    let info = selected
        .map(|session| session_details(session, context))
        .unwrap_or_default();
    let records = table(
        locale,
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
                    &context.drill_to(Page::Sessions, Page::Sessions, ("session", &trace_id)),
                    &format!("#{trace_id}"),
                    "rx-code",
                ),
                link(
                    &context.drill_to(
                        Page::Sessions,
                        Page::Devices,
                        ("device", &session.device_id),
                    ),
                    &session.device_id,
                    "rx-code",
                ),
                format!(
                    "{}<br><span class=\"rx-muted\">{} · {}</span>",
                    code(&session.nas_id),
                    transport(&session.transport),
                    family(locale, session.family)
                ),
                binding(session, locale),
                session.vlan.to_string(),
                timestamp(locale, session.issued_at),
            ]
        }),
        "No accounting bindings match this filter.",
    );
    let list = panel(
        locale,
        "Accounting bindings",
        &match locale {
            Locale::En => format!(
                "Showing up to {} matching bindings. Admission and accounting may use different transports.",
                context.result_limit()
            ),
            Locale::Zh => format!(
                "最多显示 {} 条匹配的绑定。准入和计费可能使用不同的传输方式。",
                context.result_limit()
            ),
        },
        &format!(
            "<div class=\"rx-stack\">{filter}{records}</div>{}",
            context.pager()
        ),
    );
    format!("{info}{list}")
}

fn binding(session: &ConsoleSession, locale: Locale) -> String {
    if session.closed_at.is_some() {
        locale.badge("Closed", Tone::Neutral)
    } else {
        locale.badge("Open", Tone::Info)
    }
}

fn session_details(session: &ConsoleSession, context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
    let trace_id = format!("#{}", session.trace_id);
    let device = link(
        &context.drill_to(
            Page::Sessions,
            Page::Devices,
            ("device", &session.device_id),
        ),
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
                family(locale, session.family)
            ),
        ),
        ("Accounting", binding(session, locale)),
        (
            "Granted policy",
            format!(
                "VLAN {} · {} {}",
                session.vlan,
                locale.text("Revision"),
                session.policy_version
            ),
        ),
        (
            "Credential recorded revoked",
            locale
                .text(if session.revoked { "Yes" } else { "No" })
                .to_owned(),
        ),
        ("Grant time (UTC)", timestamp(locale, session.issued_at)),
    ];
    if let Some(closed) = session.closed_at {
        fields.push(("Binding closure (UTC)", timestamp(locale, closed)));
    }
    let notes = facts(locale, &fields);
    let addresses = table(
        locale,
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
                timestamp(locale, address.first_seen),
                timestamp(locale, address.last_seen),
                address
                    .expires_at
                    .map_or_else(|| String::from("—"), |seconds| timestamp(locale, seconds)),
            ]
        }),
        "This binding has no recorded address observations.",
    );
    let availability = if session.addresses_truncated {
        format!(
            "<p class=\"rx-muted\">{}</p>",
            locale.text("Additional address observations exist for this binding.")
        )
    } else {
        String::new()
    };
    let evidence = link(
        &context.drill_to(
            Page::Sessions,
            Page::Enforcement,
            ("device", &session.device_id),
        ),
        locale.text("View enforcement evidence"),
        "rx-button",
    );
    panel(
        locale,
        "Session details",
        "An accounting binding records the grant and observations reported by the NAS.",
        &format!(
            "<div class=\"rx-stack\">{notes}<h3>{}</h3>{addresses}{availability}<div class=\"rx-actions\">{evidence}</div></div>",
            locale.text("Address observations")
        ),
    )
}

pub(super) fn network(rows: &[ConsoleNas], context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
    let selected = context
        .filters
        .nas
        .and_then(|id| rows.iter().find(|nas| nas.id == id));
    let details = selected
        .map(|nas| nas_details(nas, context))
        .unwrap_or_default();
    let records = table(
        locale,
        &[
            "NAS",
            "Registration",
            "Registered endpoints",
            "Latest observation (UTC)",
        ],
        rows.iter().map(|nas| {
            vec![
                link(
                    &context.drill_to(Page::Network, Page::Network, ("nas", &nas.id)),
                    &nas.id,
                    "rx-code",
                ),
                nas_registration(nas, locale),
                format!(
                    "{}{}",
                    nas.endpoints.len(),
                    if nas.endpoints_truncated { "+" } else { "" }
                ),
                nas.observations
                    .iter()
                    .map(|entry| entry.last_at)
                    .max()
                    .map_or_else(
                        || locale.text("Unknown").to_owned(),
                        |seconds| timestamp(locale, seconds),
                    ),
            ]
        }),
        "No registered NAS records match this view.",
    );
    let nas = context.filters.nas.unwrap_or("");
    let clear = if nas.is_empty() {
        String::new()
    } else {
        link(
            Page::Network.path(),
            locale.text("Show all NAS"),
            "rx-button rx-quiet",
        )
    };
    let filter = format!(
        r#"<form class="rx-actions" method="get" action="/console/network">{limit}
        <label class="rx-field"><span>{}</span><input name="nas" class="rx-input" value="{}" spellcheck="false"></label>
        <button type="submit" class="rx-button">{}</button>{clear}</form>"#,
        locale.text("Exact NAS ID"),
        escape(nas),
        locale.text("Find NAS"),
        limit = context.limit_field(),
    );
    let list = panel(
        locale,
        "Network access servers",
        "Registration and observations are scoped to each NAS.",
        &format!(
            "<div class=\"rx-stack\">{filter}{records}</div>{}",
            context.pager()
        ),
    );
    format!("{details}{list}")
}

fn nas_registration(nas: &ConsoleNas, locale: Locale) -> String {
    if nas.enabled {
        locale.badge("Enabled", Tone::Good)
    } else {
        locale.badge("Disabled", Tone::Neutral)
    }
}

fn nas_details(nas: &ConsoleNas, context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
    let endpoints = table(
        locale,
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
                    locale.badge("Enabled", Tone::Good)
                } else {
                    locale.badge("Disabled", Tone::Neutral)
                },
            ]
        }),
        "No address endpoints are registered for this NAS.",
    );
    let more = if nas.endpoints_truncated {
        format!(
            "<p class=\"rx-muted\">{}</p>",
            locale.text("Additional endpoints are registered for this NAS.")
        )
    } else {
        String::new()
    };
    let observations = table(
        locale,
        &["NAS transport family", "Transport", "Last seen (UTC)"],
        nas.observations.iter().map(|observation| {
            vec![
                family(locale, observation.family).to_owned(),
                transport(&observation.transport),
                timestamp(locale, observation.last_at),
            ]
        }),
        "No transport observations are recorded.",
    );
    let related = link(
        &context.drill_to(Page::Network, Page::Sessions, ("nas", &nas.id)),
        locale.text("View NAS sessions"),
        "rx-button",
    );
    panel(
        locale,
        "NAS details",
        "Transport observations record activity on the Radix-to-NAS link.",
        &format!(
            "<div class=\"rx-stack\">{}<h3>{}</h3>{endpoints}{more}<h3>{}</h3>{observations}<div class=\"rx-actions\">{related}</div></div>",
            facts(
                locale,
                &[
                    ("NAS", code(&nas.id)),
                    ("Registration", nas_registration(nas, locale))
                ]
            ),
            locale.text("Registered endpoints"),
            locale.text("Observed transports"),
        ),
    )
}

fn search_form(locale: Locale, page: Page, label: &str, value: &str, limit: &str) -> String {
    format!(
        "<form class=\"rx-actions\" method=\"get\" action=\"{}\">{limit}<label class=\"rx-field\"><span>{}</span><input class=\"rx-input\" type=\"search\" name=\"q\" value=\"{}\"></label><button class=\"rx-button\" type=\"submit\">{}</button></form>",
        page.path(),
        escape(locale.text(label)),
        escape(value),
        locale.text("Filter")
    )
}
