use super::*;
use radix_store::{ConsoleDeviceAccess, ConsoleEndpoint, ConsoleUser, OperatorLevel, UserKind};

fn owner_kind_badge(kind: UserKind, expires_at: Option<i64>, locale: Locale) -> String {
    let tone = match kind {
        UserKind::Employee => Tone::Neutral,
        UserKind::Guest => Tone::Warn,
        UserKind::Contractor => Tone::Info,
        UserKind::Service => Tone::Neutral,
    };
    let mut html = locale.badge(kind.label(), tone);
    if let Some(exp) = expires_at {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .unwrap_or(0);
        if exp <= now {
            let _ = write!(html, " {}", locale.badge("Expired", Tone::Bad));
        } else {
            let _ = write!(
                html,
                r#"<br><span class="rx-muted">{}</span>"#,
                record_time(exp, locale)
            );
        }
    }
    html
}

fn kind_select(name: &str, current: UserKind, locale: Locale) -> String {
    let opts: String = UserKind::ALL
        .into_iter()
        .map(|k| {
            let sel = if k == current { " selected" } else { "" };
            format!(
                r#"<option value="{}"{sel}>{}</option>"#,
                k.as_str(),
                escape(locale.text(k.label()))
            )
        })
        .collect();
    format!(r#"<select class="rx-input" name="{name}">{opts}</select>"#)
}

fn expiry_select(current_expires_at: Option<i64>, locale: Locale) -> String {
    let keep = current_expires_at.map_or_else(String::new, |_| {
        format!(
            r#"<option value="keep" selected>{}</option>"#,
            escape(locale.text("Keep current expiration"))
        )
    });
    let none_sel = if current_expires_at.is_none() {
        " selected"
    } else {
        ""
    };
    format!(
        r#"<select class="rx-input" name="expires_in_secs">
            {keep}
            <option value="none"{none_sel}>{no_exp}</option>
            <option value="86400">{d1}</option>
            <option value="259200">{d3}</option>
            <option value="604800">{d7}</option>
            <option value="2592000">{d30}</option>
        </select>"#,
        no_exp = escape(locale.text("No expiration")),
        d1 = escape(locale.text("24 hours")),
        d3 = escape(locale.text("3 days")),
        d7 = escape(locale.text("7 days")),
        d30 = escape(locale.text("30 days")),
    )
}

pub(super) fn owners(
    rows: &[ConsoleUser],
    selected: Option<&ConsoleUser>,
    owned_devices: &[ConsoleDevice],
    context: &Context<'_>,
) -> String {
    if let Some(owner) = selected {
        return owner_details(owner, owned_devices, context);
    }
    let locale = context.preferences.locale;
    let is_admin = context.actor.access.level() == OperatorLevel::Admin;
    let show_contact = context.actor.access.level() != OperatorLevel::Viewer;
    let csrf = context.csrf();
    let kind_filter_bar = {
        let current = context.filters.kind;
        let chip = |val: Option<&str>, label: &str| {
            let active = current == val;
            let href = match val {
                Some(v) => url(Page::Owners, &[("kind", v)]),
                None => Page::Owners.path().to_owned(),
            };
            let class = if active {
                "rx-button rx-primary"
            } else {
                "rx-button rx-quiet"
            };
            link(&href, locale.text(label), class)
        };
        format!(
            r#"<div class="rx-actions">{}{}{}{}{}</div>"#,
            chip(None, "All kinds"),
            chip(Some("employee"), "Employee"),
            chip(Some("guest"), "Guest"),
            chip(Some("contractor"), "Contractor"),
            chip(Some("service"), "Service account"),
        )
    };
    let filter = search_form(
        context,
        Page::Owners,
        "Owner name, ID, or department",
        rows.iter().flat_map(|user| {
            [
                Some(user.username.as_str()),
                Some(user.id.as_str()),
                user.department.as_deref(),
            ]
            .into_iter()
            .flatten()
        }),
    );
    let table_html = if is_admin {
        table(
            locale,
            &[
                "Owner",
                "Owner kind",
                "Department",
                "Contact",
                "Status",
                "Devices",
                "Action",
            ],
            rows.iter().map(|user| {
                let href = context.drill_to(Page::Owners, Page::Owners, ("owner", &user.id));
                let next = if user.active { "disabled" } else { "active" };
                let button = locale.text(if user.active { "Disable" } else { "Enable" });
                let action = format!(
                    r#"<form method="post" action="/console/owners/status" data-console-submit-once>{csrf}<input type="hidden" name="user_id" value="{}"><input type="hidden" name="status" value="{next}"><button class="rx-button rx-quiet" type="submit">{button}</button></form>"#,
                    escape(&user.id),
                );
                let owner_cell = format!(
                    r#"{}<br><span class="rx-muted">{}</span>"#,
                    link(&href, &user.username, ""),
                    code(&user.id),
                );
                vec![
                    owner_cell,
                    owner_kind_badge(user.kind, user.expires_at, locale),
                    user.department
                        .as_deref()
                        .map_or_else(|| "—".to_owned(), escape),
                    user.contact
                        .as_deref()
                        .map_or_else(|| "—".to_owned(), escape),
                    current::enabled(user.active, locale),
                    user.device_count.to_string(),
                    action,
                ]
            }),
            "No owners match this filter.",
        )
    } else if show_contact {
        table(
            locale,
            &[
                "Owner",
                "Owner kind",
                "Department",
                "Contact",
                "Status",
                "Devices",
            ],
            rows.iter().map(|user| {
                let href = context.drill_to(Page::Owners, Page::Owners, ("owner", &user.id));
                let owner_cell = format!(
                    r#"{}<br><span class="rx-muted">{}</span>"#,
                    link(&href, &user.username, ""),
                    code(&user.id),
                );
                vec![
                    owner_cell,
                    owner_kind_badge(user.kind, user.expires_at, locale),
                    user.department
                        .as_deref()
                        .map_or_else(|| "—".to_owned(), escape),
                    user.contact
                        .as_deref()
                        .map_or_else(|| "—".to_owned(), escape),
                    current::enabled(user.active, locale),
                    user.device_count.to_string(),
                ]
            }),
            "No owners match this filter.",
        )
    } else {
        table(
            locale,
            &["Owner", "Owner kind", "Department", "Status", "Devices"],
            rows.iter().map(|user| {
                let href = context.drill_to(Page::Owners, Page::Owners, ("owner", &user.id));
                let owner_cell = format!(
                    r#"{}<br><span class="rx-muted">{}</span>"#,
                    link(&href, &user.username, ""),
                    code(&user.id),
                );
                vec![
                    owner_cell,
                    owner_kind_badge(user.kind, user.expires_at, locale),
                    user.department
                        .as_deref()
                        .map_or_else(|| "—".to_owned(), escape),
                    current::enabled(user.active, locale),
                    user.device_count.to_string(),
                ]
            }),
            "No owners match this filter.",
        )
    };
    let list_panel = panel(
        locale,
        "Registered owners",
        "One owner can hold multiple devices. Disabling or expiring an owner blocks future access for all of their devices.",
        &format!(
            r#"<div class="rx-stack">{kind_filter_bar}{filter}{table_html}{}</div>"#,
            context.pager()
        ),
    );
    if !is_admin {
        return list_panel;
    }
    let create_form = format!(
        r#"<div id="create-owner"><form class="rx-stack" method="post" action="/console/owners/create" data-console-submit-once>{csrf}
        <div class="rx-grid">
          <label class="rx-field"><span>{id_label}</span><input class="rx-input rx-code" name="user_id" maxlength="64" autocomplete="off" spellcheck="false" placeholder="e.g. alice" required></label>
          <label class="rx-field"><span>{name_label}</span><input class="rx-input" name="username" maxlength="128" autocomplete="off" spellcheck="false" placeholder="e.g. Alice Lin" required></label>
          <label class="rx-field"><span>{kind_label}</span>{kind_field}</label>
        </div>
        <div class="rx-grid">
          <label class="rx-field"><span>{dept_label}</span><input class="rx-input" name="department" maxlength="80" autocomplete="off" placeholder="{dept_ph}"></label>
          <label class="rx-field"><span>{contact_label}</span><input class="rx-input" name="contact" maxlength="128" autocomplete="off" placeholder="{contact_ph}"></label>
          <label class="rx-field"><span>{exp_label}</span>{exp_field}</label>
        </div>
        <div class="rx-actions"><button class="rx-button rx-primary" type="submit">{submit}</button></div></form></div>"#,
        id_label = locale.text("Owner ID"),
        name_label = locale.text("Owner name"),
        kind_label = locale.text("Owner kind"),
        kind_field = kind_select("kind", UserKind::Employee, locale),
        dept_label = locale.text("Department"),
        dept_ph = escape(locale.text("e.g. R&D / Finance")),
        contact_label = locale.text("Contact"),
        contact_ph = escape(locale.text("Phone, email, or extension")),
        exp_label = locale.text("Account validity (optional for guests)"),
        exp_field = expiry_select(None, locale),
        submit = locale.text("Create owner"),
    );
    let create_panel = panel(
        locale,
        "Add an owner",
        "Create an employee, guest, contractor, or service account before assigning devices.",
        &create_form,
    );
    format!(r#"<div class="rx-stack">{list_panel}{create_panel}</div>"#)
}

fn owner_details(owner: &ConsoleUser, devices: &[ConsoleDevice], context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
    let is_admin = context.actor.access.level() == OperatorLevel::Admin;
    let show_contact = context.actor.access.level() != OperatorLevel::Viewer;
    let csrf = context.csrf();
    let mut info_rows = vec![
        ("Owner name", escape(&owner.username)),
        ("Owner ID", code(&owner.id)),
        (
            "Owner kind",
            owner_kind_badge(owner.kind, owner.expires_at, locale),
        ),
        (
            "Department",
            owner
                .department
                .as_deref()
                .map_or_else(|| "—".to_owned(), escape),
        ),
    ];
    if show_contact {
        info_rows.push((
            "Contact",
            owner
                .contact
                .as_deref()
                .map_or_else(|| "—".to_owned(), escape),
        ));
    }
    info_rows.push(("Status", current::enabled(owner.active, locale)));
    info_rows.push(("Assigned devices", owner.device_count.to_string()));
    let summary = facts(locale, &info_rows);
    let status_action = if is_admin {
        let next = if owner.active { "disabled" } else { "active" };
        let button = locale.text(if owner.active {
            "Disable owner"
        } else {
            "Enable owner"
        });
        format!(
            r#"<form class="rx-actions" method="post" action="/console/owners/status" data-console-submit-once>{csrf}<input type="hidden" name="user_id" value="{}"><input type="hidden" name="status" value="{next}"><button class="rx-button rx-quiet" type="submit">{button}</button></form>"#,
            escape(&owner.id),
        )
    } else {
        String::new()
    };
    let edit_profile = if is_admin {
        let keep_exp = owner
            .expires_at
            .map_or_else(String::new, |ts| hidden("expires_at", &ts.to_string()));
        format!(
            r#"<details><summary>{title}</summary><form class="rx-stack" method="post" action="/console/owners/profile" data-console-submit-once>{csrf}
            <input type="hidden" name="user_id" value="{uid}">
            <input type="hidden" name="expected_version" value="{ver}">
            {keep_exp}
            <div class="rx-grid">
              <label class="rx-field"><span>{kind_label}</span>{kind_field}</label>
              <label class="rx-field"><span>{dept_label}</span><input class="rx-input" name="department" maxlength="80" value="{dept}"></label>
              <label class="rx-field"><span>{contact_label}</span><input class="rx-input" name="contact" maxlength="128" value="{contact}"></label>
            </div>
            <div class="rx-grid">
              <label class="rx-field"><span>{exp_label}</span>{exp_field}</label>
            </div>
            <div class="rx-actions"><button class="rx-button rx-primary" type="submit">{submit}</button></div></form></details>"#,
            title = locale.text("Edit owner profile"),
            uid = escape(&owner.id),
            ver = owner.profile_version,
            kind_label = locale.text("Owner kind"),
            kind_field = kind_select("kind", owner.kind, locale),
            dept_label = locale.text("Department"),
            dept = escape(owner.department.as_deref().unwrap_or("")),
            contact_label = locale.text("Contact"),
            contact = escape(owner.contact.as_deref().unwrap_or("")),
            exp_label = locale.text("Account validity"),
            exp_field = expiry_select(owner.expires_at, locale),
            submit = locale.text("Save profile"),
        )
    } else {
        String::new()
    };
    let info_panel = panel(
        locale,
        "Owner details",
        "Disabling an owner blocks future access without clearing existing revocations.",
        &format!(r#"<div class="rx-stack">{summary}{status_action}{edit_profile}</div>"#),
    );
    let dev_table = table(
        locale,
        &[
            "Device",
            "Current status",
            "Valid / total certificates",
            "Configured VLAN",
            "Next step",
        ],
        devices.iter().map(|device| {
            let href = context.drill_to(Page::Owners, Page::Devices, ("device", &device.id));
            vec![
                identity_link(
                    &href,
                    device_name(device, locale),
                    device.device_type.as_deref(),
                    &device.id,
                ),
                current::badge(device, locale),
                current::valid_count(device),
                vlan(device.vlan),
                current::next_step(device, locale),
            ]
        }),
        "No devices are currently assigned to this owner.",
    );
    let devices_panel = panel(locale, "Assigned devices", "", &dev_table);
    let add_device_panel = if is_admin && owner.active {
        let form = format!(
            r#"<form class="rx-stack" method="post" action="/console/devices/create" data-console-submit-once>{csrf}
            <input type="hidden" name="user_id" value="{}">
            <div class="rx-grid">
              <label class="rx-field"><span>{dev_id}</span><input class="rx-input rx-code" name="device" maxlength="64" autocomplete="off" spellcheck="false" required></label>
              <label class="rx-field"><span>{vlan}</span><input class="rx-input" type="number" name="vlan" min="1" max="4094" value="10" required></label>
            </div>
            <div class="rx-grid">
              <label class="rx-field"><span>{display}</span><input class="rx-input" name="name" maxlength="80" autocomplete="off"></label>
              <label class="rx-field"><span>{kind}</span><input class="rx-input" name="kind" maxlength="40" autocomplete="off"></label>
            </div>
            <div class="rx-actions"><button class="rx-button rx-primary" type="submit">{submit}</button></div></form>"#,
            escape(&owner.id),
            dev_id = locale.text("Device ID"),
            vlan = locale.text("Initial VLAN"),
            display = locale.text("Device name"),
            kind = locale.text("Device type"),
            submit = locale.text("Add device for this owner"),
        );
        panel(locale, "Add device for this owner", "", &form)
    } else {
        String::new()
    };
    format!(r#"<div class="rx-stack">{info_panel}{devices_panel}{add_device_panel}</div>"#)
}

pub(super) fn devices(
    rows: &[ConsoleDevice],
    users: &[ConsoleUser],
    selected: Option<&ConsoleDevice>,
    access: Option<&ConsoleDeviceAccess>,
    latest_session: Option<&ConsoleSession>,
    context: &Context<'_>,
) -> String {
    if let Some(device) = selected {
        return device_details(device, users, access, latest_session, context);
    }
    let locale = context.preferences.locale;
    let filter = search_form(
        context,
        Page::Devices,
        "Device name, type or ID",
        rows.iter().flat_map(|device| {
            [
                device.display_name.as_deref(),
                device.device_type.as_deref(),
                Some(&device.id),
            ]
            .into_iter()
            .flatten()
        }),
    );
    let records = table(
        locale,
        &[
            "Device",
            "Owner",
            "Current status",
            "Valid / total certificates",
            "Configured VLAN",
            "Open bindings",
            "Next step",
        ],
        rows.iter().map(|device| {
            let href = context.drill_to(Page::Devices, Page::Devices, ("device", &device.id));
            let owner_href =
                context.drill_to(Page::Devices, Page::Owners, ("owner", &device.owner_id));
            let dept_tag = device
                .owner_department
                .as_deref()
                .map_or_else(String::new, |d| format!(" · {}", escape(d)));
            let owner_cell = format!(
                r#"{} <span class="rx-muted">({}{dept_tag})</span><br>{} {}"#,
                link(&owner_href, &device.owner_username, ""),
                code(&device.owner_id),
                owner_kind_badge(device.owner_kind, None, locale),
                current::enabled(device.owner_active, locale),
            );
            vec![
                identity_link(
                    &href,
                    device_name(device, locale),
                    device.device_type.as_deref(),
                    &device.id,
                ),
                owner_cell,
                current::badge(device, locale),
                current::valid_count(device),
                vlan(device.vlan),
                device.open_bindings.to_string(),
                current::next_step(device, locale),
            ]
        }),
        "No devices match this filter.",
    );
    let inventory_panel = panel(
        locale,
        "Device inventory",
        "",
        &format!("{filter}{records}{}", context.pager()),
    );
    if context.actor.access.level() != OperatorLevel::Admin {
        return inventory_panel;
    }
    let provisioning = device_provisioning_panel(users, context);
    format!(r#"<div class="rx-stack">{inventory_panel}{provisioning}</div>"#)
}

fn device_provisioning_panel(users: &[ConsoleUser], context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
    let csrf = context.csrf();
    let active_users: Vec<(&str, String)> = users
        .iter()
        .filter(|user| user.active)
        .map(|user| (user.id.as_str(), format!("{} ({})", user.username, user.id)))
        .collect();
    let manage_owners = link(
        Page::Owners.path(),
        locale.text("Manage owners"),
        "rx-button rx-quiet",
    );
    let device_form = if active_users.is_empty() {
        format!(
            r#"<div class="rx-stack"><p class="rx-muted">{}</p><div class="rx-actions">{manage_owners}</div></div>"#,
            locale.text("Create an active owner before adding a device.")
        )
    } else {
        let options: String = active_users
            .iter()
            .map(|(id, label)| {
                format!(
                    r#"<option value="{}">{}</option>"#,
                    escape(id),
                    escape(label)
                )
            })
            .collect();
        format!(
            r#"<div id="provision"><form class="rx-stack" method="post" action="/console/devices/create" data-console-submit-once>{csrf}
            <div class="rx-grid">
              <label class="rx-field"><span>{dev_id}</span><input class="rx-input rx-code" name="device" maxlength="64" autocomplete="off" spellcheck="false" required></label>
              <label class="rx-field"><span>{owner}</span><select class="rx-input" name="user_id" required>{options}</select></label>
              <label class="rx-field"><span>{vlan}</span><input class="rx-input" type="number" name="vlan" min="1" max="4094" value="10" required></label>
            </div>
            <div class="rx-grid">
              <label class="rx-field"><span>{display}</span><input class="rx-input" name="name" maxlength="80" autocomplete="off"></label>
              <label class="rx-field"><span>{kind}</span><input class="rx-input" name="kind" maxlength="40" autocomplete="off"></label>
            </div>
            <div class="rx-actions"><button class="rx-button rx-primary" type="submit">{submit}</button>{manage_owners}</div></form></div>"#,
            dev_id = locale.text("Device ID"),
            owner = locale.text("Owner"),
            vlan = locale.text("Initial VLAN"),
            display = locale.text("Device name"),
            kind = locale.text("Device type"),
            submit = locale.text("Provision device"),
        )
    };
    panel(
        locale,
        "Register a new device",
        "Assign the device to an active owner and choose its initial VLAN. Owners are managed separately under Owners.",
        &device_form,
    )
}

pub(super) fn identity_link(href: &str, name: &str, kind: Option<&str>, id: &str) -> String {
    let mut title = link(href, name, "");
    if let Some(kind) = kind {
        let _ = write!(
            title,
            r#" <span class="rx-muted">· {}</span>"#,
            escape(kind)
        );
    }
    format!(
        r#"{title}<span class="rx-device-id rx-code rx-muted">{}</span>"#,
        escape(id),
    )
}

pub(super) fn device_name(device: &ConsoleDevice, locale: Locale) -> &str {
    device
        .display_name
        .as_deref()
        .unwrap_or_else(|| locale.text("Unnamed device"))
}

pub(super) fn device_type(device: &ConsoleDevice, locale: Locale) -> &str {
    device
        .device_type
        .as_deref()
        .unwrap_or_else(|| locale.text("Type not set"))
}

fn vlan(value: Option<u16>) -> String {
    value.map_or_else(|| "—".into(), |vlan| format!("VLAN {vlan}"))
}

fn device_details(
    device: &ConsoleDevice,
    users: &[ConsoleUser],
    access: Option<&ConsoleDeviceAccess>,
    latest_session: Option<&ConsoleSession>,
    context: &Context<'_>,
) -> String {
    let locale = context.preferences.locale;
    let owner_href = context.drill_to(Page::Devices, Page::Owners, ("owner", &device.owner_id));
    let mut fields = vec![
        ("Device type", escape(device_type(device, locale))),
        ("Device ID", code(&device.id)),
        ("Owner account", {
            let dept = device
                .owner_department
                .as_deref()
                .map(|d| format!(r#" <span class="rx-muted">{}</span>"#, escape(d)))
                .unwrap_or_default();
            format!(
                r#"{} <span class="rx-muted">({})</span> {} {}{}"#,
                link(&owner_href, &device.owner_username, ""),
                code(&device.owner_id),
                owner_kind_badge(device.owner_kind, device.owner_expires_at, locale),
                current::enabled(device.owner_active, locale),
                dept,
            )
        }),
        ("Open bindings", device.open_bindings.to_string()),
    ];
    if let Some(reason) = &device.disabled_reason {
        fields.push(("Disable reason", changes::revocation_reason(locale, reason)));
    }
    let summary = facts(locale, &fields);
    let profile = if context.actor.access.level() == OperatorLevel::Admin {
        profile_form(device, context)
    } else {
        String::new()
    };
    let reassign = if context.actor.access.level() == OperatorLevel::Admin {
        let targets: Vec<&ConsoleUser> = users
            .iter()
            .filter(|u| u.active && u.id != device.owner_id)
            .collect();
        if targets.is_empty() {
            String::new()
        } else {
            let options: String = targets
                .iter()
                .map(|u| {
                    format!(
                        r#"<option value="{}">{} ({})</option>"#,
                        escape(&u.id),
                        escape(&u.username),
                        escape(&u.id)
                    )
                })
                .collect();
            format!(
                r#"<details><summary>{title}</summary><form class="rx-stack" method="post" action="/console/devices/reassign" data-console-submit-once>{csrf}
                <input type="hidden" name="device" value="{dev}">
                <p class="rx-muted">{warn}</p>
                <label class="rx-field"><span>{new_owner}</span><select class="rx-input" name="user_id" required>{options}</select></label>
                <div class="rx-actions"><button class="rx-button" type="submit">{submit}</button></div></form></details>"#,
                title = locale.text("Reassign device to another owner"),
                csrf = context.csrf(),
                dev = escape(&device.id),
                warn = locale.text("Reassigning automatically revokes the current owner's active certificates on this device and cancels unused enrollment links. Historical certificate ownership is preserved for audit."),
                new_owner = locale.text("New owner"),
                submit = locale.text("Confirm reassignment"),
            )
        }
    } else {
        String::new()
    };
    let identity = panel(
        locale,
        "Device details",
        "",
        &format!(r#"<div class="rx-stack">{summary}{profile}{reassign}</div>"#),
    );
    let mut policy = vec![
        ("Configured VLAN", vlan(device.vlan)),
        (
            "Policy revision",
            device
                .policy_version
                .map_or_else(|| "—".into(), |version| version.to_string()),
        ),
        ("Certificates", device.credential_count.to_string()),
        (
            "Expired certificates",
            device.expired_credentials.to_string(),
        ),
        (
            "Revoked certificates",
            device.revoked_credentials.to_string(),
        ),
    ];
    for (label, count) in [
        ("Not yet valid", device.pending_credentials),
        (
            "Missing certificate fingerprint",
            device.unpinned_credentials,
        ),
    ] {
        if count > 0 {
            policy.push((label, count.to_string()));
        }
    }
    let policy = panel(
        locale,
        "Policy and certificates",
        "",
        &facts(locale, &policy),
    );
    let current = current::summary(device, locale);
    let records = access.map_or_else(String::new, |access| {
        device_access(access, latest_session, context)
    });
    let related = [
        (Page::Sessions, "View sessions"),
        (Page::Policies, "View policy"),
        (Page::Credentials, "View certificates"),
        (Page::Enforcement, "Revocation and access status"),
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
    let primary_action = if context.allows(OperatorCapability::IssueInvitation)
        && context.configured_enrollment
    {
        use radix_store::ConsoleReadiness;
        let can_replace = context.allows(OperatorCapability::RevokeDevice)
            && device.active
            && device.owner_active
            && device.vlan.is_some();
        let cred_href = context.drill_to(Page::Devices, Page::Credentials, ("device", &device.id));
        match device.readiness {
            ConsoleReadiness::NoCertificate => format!(
                r#"<div class="rx-actions"><a class="rx-button rx-primary" href="{}">{}</a></div>"#,
                escape(&cred_href),
                locale.text("Issue enrollment certificate"),
            ),
            ConsoleReadiness::Expired => format!(
                r#"<div class="rx-actions"><a class="rx-button rx-primary" href="{}">{}</a></div>"#,
                escape(&cred_href),
                locale.text("Start recovery re-enrollment"),
            ),
            ConsoleReadiness::Revoked if can_replace => format!(
                r#"<div class="rx-actions"><a class="rx-button rx-primary" href="{}#replace">{}</a></div>"#,
                escape(&cred_href),
                locale.text("Reissue replacement enrollment link"),
            ),
            ConsoleReadiness::Ready | ConsoleReadiness::Expiring if can_replace => format!(
                r#"<div class="rx-actions"><a class="rx-button rx-quiet" href="{}#replace">{}</a></div>"#,
                escape(&cred_href),
                locale.text("Lost certificate? Revoke & reissue"),
            ),
            _ => String::new(),
        }
    } else {
        String::new()
    };
    format!(
        r#"<nav class="rx-panel rx-device-tabs" aria-label="{}">
            <span class="rx-button" aria-current="page">{}</span>{related}
        </nav>
        {current}{primary_action}<div class="rx-device-sections rx-stack"><div class="rx-device-grid">{identity}{policy}</div>{records}</div>"#,
        locale.text("Device details"),
        locale.text("Device overview"),
    )
}

fn device_access(
    access: &ConsoleDeviceAccess,
    latest_session: Option<&ConsoleSession>,
    context: &Context<'_>,
) -> String {
    let locale = context.preferences.locale;
    // An admission can precede the first accounting update, so the latest
    // two records can refer to different authentication attempts.
    let admission = access.latest.as_ref().map_or_else(
        || empty_record(locale, "No confirmed admission has been recorded."),
        |event| {
            let mut fields = vec![
                (
                    "Access result",
                    locale.badge("Allowed at that time", Tone::Neutral),
                ),
                ("Admission time", record_time(event.created_at, locale)),
                ("Switch or access point", escape(&event.nas_id)),
                ("Granted VLAN", vlan(event.granted_vlan)),
                (
                    "Switch protocol",
                    transport_label(&event.transport, event.family, locale),
                ),
            ];
            if event.session.is_none() {
                fields.push((
                    "Session record",
                    locale.badge("No session record", Tone::Neutral),
                ));
            }
            fields.push((
                "Record number",
                record_link(context, Page::Diagnostics, event.trace_id),
            ));
            facts(locale, &fields)
        },
    );
    let accounting = access.latest_session.as_ref().map_or_else(
        || empty_record(locale, "No session start has been recorded."),
        |event| {
            let closed_at = event.session.as_ref().and_then(|binding| binding.closed_at);
            let state = match closed_at {
                Some(_) => locale.badge("End recorded", Tone::Neutral),
                None => locale.badge("No end recorded", Tone::Neutral),
            };
            let mut fields = vec![("Binding state", state)];
            if access.latest.as_ref().map(|row| row.trace_id) != Some(event.trace_id) {
                fields.extend([
                    ("Admission time", record_time(event.created_at, locale)),
                    ("Switch or access point", escape(&event.nas_id)),
                    ("Granted VLAN", vlan(event.granted_vlan)),
                ]);
            }
            if let Some(session) = latest_session.filter(|s| s.trace_id == event.trace_id) {
                let addresses = if session.addresses.is_empty() {
                    locale
                        .text("This binding has no recorded address observations.")
                        .to_owned()
                } else {
                    session_addresses(session)
                };
                fields.push(("Address records", addresses));
                if let Some(last) = session
                    .addresses
                    .iter()
                    .map(|address| address.last_seen)
                    .max()
                {
                    fields.push(("Last seen", record_time(last, locale)));
                }
            }
            fields.push((
                "Session end",
                closed_at.map_or_else(|| "—".into(), |time| record_time(time, locale)),
            ));
            fields.push((
                "Record number",
                record_link(context, Page::Sessions, event.trace_id),
            ));
            facts(locale, &fields)
        },
    );
    format!(
        r#"<section class="rx-history" data-device-history>
          <div class="rx-history-heading"><h2>{}</h2><span class="rx-muted">{}</span></div>
          <div class="rx-device-grid">{}{}</div>
        </section>"#,
        locale.text("Access history"),
        locale.text("Past results do not confirm current access or connectivity."),
        panel(locale, "Last successful authentication", "", &admission),
        panel(locale, "Latest recorded session", "", &accounting),
    )
}

fn empty_record(locale: Locale, message: &str) -> String {
    format!(r#"<p class="rx-empty">{}</p>"#, locale.text(message))
}

fn record_link(context: &Context<'_>, page: Page, trace_id: i64) -> String {
    let (param, action) = if page == Page::Diagnostics {
        ("event", "Open access record")
    } else {
        ("session", "Open session record")
    };
    link(
        &context.drill_to(Page::Devices, page, (param, &trace_id.to_string())),
        &format!("#{trace_id} · {}", context.preferences.locale.text(action)),
        "",
    )
}

fn transport_label(protocol: &str, version: u8, locale: Locale) -> String {
    format!("{} · {}", transport(protocol), family(locale, version))
}

fn profile_form(device: &ConsoleDevice, context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
    let csrf = context.csrf();
    let identity = hidden("device", &device.id);
    let version = hidden("version", &device.profile_version.to_string());
    let back = hidden(
        "back",
        &context
            .filters
            .href(Page::Devices, &[("device", &device.id)]),
    );
    let kinds = match locale {
        Locale::En => [
            "Office computer",
            "Laptop",
            "Phone",
            "Tablet",
            "Printer",
            "Desk phone",
            "Camera",
            "Server",
        ],
        Locale::Zh => [
            "办公终端",
            "笔记本",
            "手机",
            "平板电脑",
            "打印机",
            "座机",
            "摄像头",
            "服务器",
        ],
    };
    let choices = suggestions(kinds);
    format!(
        r#"<details class="rx-profile-editor"><summary>{edit}</summary>
        <form class="rx-profile-form" method="post" action="/console/devices/profile">{csrf}{identity}{version}{back}
        <label class="rx-field"><span>{name}</span><input class="rx-input" name="name" value="{current_name}" maxlength="80" placeholder="{example_name}"></label>
        <label class="rx-field"><span>{kind}</span><input class="rx-input" name="kind" type="search" list="device-kinds" autocomplete="off" value="{current_kind}" maxlength="40" placeholder="{example_kind}"></label>
        <datalist id="device-kinds">{choices}</datalist>
        <button class="rx-button rx-primary" type="submit">{save}</button></form></details>"#,
        edit = locale.text("Edit device name and type"),
        name = locale.text("Device name"),
        current_name = escape(device.display_name.as_deref().unwrap_or("")),
        example_name = locale.text("e.g. Reception laptop"),
        kind = locale.text("Device type"),
        current_kind = escape(device.device_type.as_deref().unwrap_or("")),
        example_kind = locale.text("e.g. Laptop, printer, desk phone"),
        save = locale.text("Save device details"),
    )
}

pub(super) fn sessions(
    rows: &[ConsoleSession],
    selected: Option<&ConsoleSession>,
    current: Option<&ConsoleDevice>,
    context: &Context<'_>,
) -> String {
    let locale = context.preferences.locale;
    let query = search_field(
        context,
        "Device or NAS",
        rows.iter().flat_map(|session| {
            [
                session.display_name.as_deref(),
                session.device_type.as_deref(),
                Some(session.device_id.as_str()),
                Some(session.nas_id.as_str()),
            ]
            .into_iter()
            .flatten()
        }),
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
        ("nas", "Switch or access point", context.filters.nas),
    ] {
        if let Some(value) = value {
            let device = rows
                .first()
                .filter(|entry| name == "device" && entry.device_id == value);
            let title = device
                .and_then(|entry| entry.display_name.as_deref())
                .map_or_else(String::new, |label| format!("{} · ", escape(label)));
            let _ = write!(
                scope,
                "<span>{} {title}{}</span>",
                locale.text(label),
                code(value)
            );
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
    if !scope.is_empty()
        || context.filters.q.is_some()
        || context.filters.open.is_some()
        || context.filters.transport.is_some()
    {
        let clear = link(
            Page::Sessions.path(),
            locale.text("Clear scope"),
            "rx-button rx-quiet",
        );
        scope = format!("<div class=\"rx-actions\">{scope}{clear}</div>");
    }
    let filter = format!(
        "<div class=\"rx-stack\">{scope}<form class=\"rx-actions rx-session-filter\" method=\"get\" action=\"{}\">{keys}{query}{state}{transport_filter}<button class=\"rx-button rx-primary\" type=\"submit\">{}</button></form></div>",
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
            "Switch or access point",
            "Binding",
            "Granted VLAN",
            "Address records",
            "Admission time",
        ],
        rows.iter().map(|session| {
            let trace_id = session.trace_id.to_string();
            vec![
                link(
                    &context.drill_to(Page::Sessions, Page::Sessions, ("session", &trace_id)),
                    &format!("#{trace_id}"),
                    "rx-code",
                ),
                session_device(session, context),
                format!(
                    r#"{}<br><span class="rx-muted">{}</span>"#,
                    escape(&session.nas_id),
                    transport_label(&session.transport, session.family, locale),
                ),
                binding(session, locale),
                vlan(Some(session.vlan)),
                session_addresses(session),
                record_time(session.issued_at, locale),
            ]
        }),
        "No accounting bindings match this filter.",
    );
    let list = panel(
        locale,
        "Accounting bindings",
        &match locale {
            Locale::En => format!(
                "Up to {} records per page. An open session does not guarantee that the device is still online.",
                context.result_limit()
            ),
            Locale::Zh => format!(
                "每页最多 {} 条。未收到会话结束记录的设备可能已经离线。",
                context.result_limit()
            ),
        },
        &format!(
            r#"<div class="rx-stack">{filter}{records}</div>{}"#,
            context.pager()
        ),
    );
    let state = current.map_or_else(String::new, |d| current::scoped(d, Page::Sessions, context));
    format!("{state}{info}{list}")
}

fn session_device(session: &ConsoleSession, context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
    let href = context.drill_to(
        Page::Sessions,
        Page::Devices,
        ("device", &session.device_id),
    );
    let name = session
        .display_name
        .as_deref()
        .unwrap_or_else(|| locale.text("Unnamed device"));
    identity_link(
        &href,
        name,
        session.device_type.as_deref(),
        &session.device_id,
    )
}

fn session_addresses(session: &ConsoleSession) -> String {
    address_summary(
        session
            .addresses
            .iter()
            .map(|entry| format!("{}/{}", entry.address, entry.prefix)),
        session.addresses_truncated,
    )
}

fn binding(session: &ConsoleSession, locale: Locale) -> String {
    if session.closed_at.is_some() {
        locale.badge("Closed", Tone::Neutral)
    } else {
        locale.badge("No end recorded", Tone::Neutral)
    }
}

fn session_details(session: &ConsoleSession, context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
    let trace_id = format!("#{}", session.trace_id);
    let summary = facts(
        locale,
        &[
            ("Device", session_device(session, context)),
            ("Switch or access point", escape(&session.nas_id)),
            (
                "Switch protocol",
                transport_label(&session.transport, session.family, locale),
            ),
            (
                "Granted policy",
                format!(
                    "VLAN {} · {} {}",
                    session.vlan,
                    locale.text("Revision"),
                    session.policy_version,
                ),
            ),
            (
                "Credential recorded revoked",
                if session.revoked {
                    locale.badge("Yes", Tone::Bad)
                } else {
                    locale.text("No").to_owned()
                },
            ),
        ],
    );
    let notes = facts(
        locale,
        &[
            ("Trace", code(&trace_id)),
            ("Binding state", binding(session, locale)),
            ("Admission time", record_time(session.issued_at, locale)),
            (
                "Session end",
                session
                    .closed_at
                    .map_or_else(|| "—".into(), |time| record_time(time, locale)),
            ),
        ],
    );
    let addresses = table(
        locale,
        &[
            "Observed range",
            "Source",
            "First seen",
            "Last seen",
            "Expiry",
        ],
        session.addresses.iter().map(|address| {
            vec![
                code(&format!("{}/{}", address.address, address.prefix)),
                if address.source == "accounting" {
                    locale.text("Accounting report").into()
                } else {
                    escape(&address.source)
                },
                record_time(address.first_seen, locale),
                record_time(address.last_seen, locale),
                address
                    .expires_at
                    .map_or_else(|| String::from("—"), |seconds| record_time(seconds, locale)),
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
    let enforcement = link(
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
            "<div class=\"rx-stack\"><div class=\"rx-device-grid\">{summary}{notes}</div><h3>{}</h3>{addresses}{availability}<div class=\"rx-actions\">{enforcement}</div></div>",
            locale.text("Address observations")
        ),
    )
}

pub(super) fn network(rows: &[ConsoleNas], switches: &[String], context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
    let selected = context
        .filters
        .nas
        .and_then(|id| rows.iter().find(|nas| nas.id == id));
    let filter = network_filter(switches, context);
    if let Some(nas) = selected {
        return format!("{filter}{}", nas_details(nas, context));
    }
    let records = table(
        locale,
        &[
            "Switch or access point",
            "Registration",
            "Registered endpoints",
            "Latest contact",
        ],
        rows.iter().map(|nas| {
            vec![
                link(
                    &context.drill_to(Page::Network, Page::Network, ("nas", &nas.id)),
                    &nas.id,
                    "",
                ),
                current::enabled(nas.enabled, locale),
                address_summary(
                    nas.endpoints.iter().map(endpoint_address),
                    nas.endpoints_truncated,
                ),
                nas.observations
                    .iter()
                    .map(|entry| entry.last_at)
                    .max()
                    .map_or_else(
                        || locale.text("Unknown").to_owned(),
                        |seconds| record_time(seconds, locale),
                    ),
            ]
        }),
        "No registered NAS records match this view.",
    );
    panel(
        locale,
        "Network access servers",
        "",
        &format!("{filter}{records}{}", context.pager()),
    )
}

fn network_filter(switches: &[String], context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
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
    // A full set of suggestions may have been truncated. Preserve exact manual lookup.
    let field = if switches.len() < 100 && (nas.is_empty() || switches.iter().any(|id| id == nas)) {
        let mut choices = format!(
            r#"<option value="">{}</option>"#,
            locale.text("All switches")
        );
        for id in switches {
            let selected = if nas == id { " selected" } else { "" };
            let value = escape(id);
            let _ = write!(
                choices,
                r#"<option value="{value}"{selected}>{value}</option>"#
            );
        }
        format!(r#"<select class="rx-select" name="nas">{choices}</select>"#)
    } else {
        format!(
            r#"<input type="search" name="nas" class="rx-input" list="network-switches" autocomplete="off" value="{}" spellcheck="false">
            <datalist id="network-switches">{}</datalist>"#,
            escape(nas),
            suggestions(switches.iter().map(String::as_str)),
        )
    };
    format!(
        r#"<form class="rx-actions rx-inventory-filter" method="get" action="/console/network">{limit}
        <label class="rx-field"><span>{}</span>{field}</label>
        <button type="submit" class="rx-button rx-primary">{}</button>{clear}</form>"#,
        locale.text("Exact NAS ID"),
        locale.text("Find NAS"),
        limit = context.limit_field(),
    )
}

fn address_summary(addresses: impl Iterator<Item = String>, truncated: bool) -> String {
    let entries = addresses.map(|entry| code(&entry)).collect::<Vec<_>>();
    if entries.is_empty() {
        return "—".into();
    }
    let (primary, others) = entries.split_at(entries.len().min(3));
    let mut content = primary.join("<br>");
    if !others.is_empty() {
        let more = if truncated { "+" } else { "" };
        let _ = write!(
            content,
            r#"<details><summary>+{}{more}</summary>{}</details>"#,
            others.len(),
            others.join("<br>"),
        );
    }
    format!(r#"<div class="rx-inventory-addresses">{content}</div>"#)
}

fn endpoint_address(endpoint: &ConsoleEndpoint) -> String {
    match endpoint.address {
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
    }
}

fn nas_details(nas: &ConsoleNas, context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
    let endpoints = table(
        locale,
        &["Endpoint", "Purpose", "Transport", "Registration"],
        nas.endpoints.iter().map(|endpoint| {
            vec![
                code(&endpoint_address(endpoint)),
                match (locale, endpoint.purpose.as_str()) {
                    (Locale::Zh, "source") => "请求来源".into(),
                    (Locale::Zh, "control") => "控制地址".into(),
                    (_, purpose) => escape(purpose),
                },
                transport(&endpoint.transport),
                current::enabled(endpoint.enabled, locale),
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
        &["NAS transport family", "Transport", "Last seen"],
        nas.observations.iter().map(|observation| {
            vec![
                family(locale, observation.family).to_owned(),
                transport(&observation.transport),
                record_time(observation.last_at, locale),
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
                    ("Switch or access point", escape(&nas.id)),
                    ("Registration", current::enabled(nas.enabled, locale))
                ]
            ),
            locale.text("Registered endpoints"),
            locale.text("Observed transports"),
        ),
    )
}

fn suggestions<'a>(values: impl IntoIterator<Item = &'a str>) -> String {
    let mut options = String::new();
    let mut seen = std::collections::BTreeSet::new();
    for value in values {
        if seen.insert(value) {
            let _ = write!(options, r#"<option value="{}"></option>"#, escape(value));
        }
    }
    options
}

fn search_form<'a>(
    context: &Context<'_>,
    page: Page,
    label: &str,
    hints: impl IntoIterator<Item = &'a str>,
) -> String {
    let locale = context.preferences.locale;
    let search = search_field(context, label, hints);
    let state = select(
        locale,
        "status",
        "Device attention",
        context.filters.status.unwrap_or(""),
        &[("", "All devices"), ("attention", "Needs attention")],
    );
    let reset = if context.filters.q.is_some() || context.filters.status.is_some() {
        link(
            page.path(),
            locale.text("Clear scope"),
            "rx-button rx-quiet",
        )
    } else {
        String::new()
    };
    format!(
        r#"<form class="rx-actions rx-inventory-filter" method="get" action="{}">{}{search}{state}
        <button class="rx-button rx-primary" type="submit">{}</button>{reset}</form>"#,
        page.path(),
        context.limit_field(),
        locale.text("Filter"),
    )
}

fn search_field<'a>(
    context: &Context<'_>,
    label: &str,
    hints: impl IntoIterator<Item = &'a str>,
) -> String {
    let locale = context.preferences.locale;
    format!(
        r#"<label class="rx-field"><span>{}</span>
        <input class="rx-input" type="search" name="q" list="inventory-hints" value="{}" autocomplete="off" spellcheck="false"></label>
        <datalist id="inventory-hints">{}</datalist>"#,
        escape(locale.text(label)),
        escape(context.filters.q.unwrap_or_default()),
        suggestions(hints),
    )
}
