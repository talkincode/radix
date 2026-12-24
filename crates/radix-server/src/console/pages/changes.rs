use super::{
    super::{can_prepare_invitation, can_replace_credentials},
    *,
};
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) fn credentials(
    data: &ConsoleEnrollment,
    choices: &DeviceChoices,
    context: &Context<'_>,
) -> String {
    let locale = context.preferences.locale;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_secs()).ok());
    let certificates = table(
        locale,
        &[
            "Device",
            "Certificate",
            "Issuer",
            "Valid from",
            "Expires",
            "Certificate status",
        ],
        data.certificates.iter().map(|certificate| {
            let state = current::certificate_badge(certificate, locale);
            let mut device = device_link(
                choices,
                &context.drill_to(
                    Page::Credentials,
                    Page::Devices,
                    ("device", &certificate.device_id),
                ),
                &certificate.device_id,
            );
            if certificate.access_disabled {
                let _ = write!(
                    device,
                    " {}",
                    locale.badge("New access is disabled", Tone::Neutral)
                );
            }
            vec![
                device,
                code(&certificate.id),
                code(&certificate.issuer_id),
                record_time(certificate.not_before, locale),
                record_time(certificate.not_after, locale),
                state,
            ]
        }),
        "No certificates match this view.",
    );
    let invitations = table(
        locale,
        &["Device", "Purpose", "Created", "Expires", "Status"],
        data.invitations.iter().map(|invitation| {
            let state = if invitation.issued_at.is_some() {
                locale.badge("Redeemed", Tone::Neutral)
            } else if now.is_some_and(|now| invitation.expires_at <= now) {
                locale.badge("Expired", Tone::Neutral)
            } else {
                locale.badge("Pending", Tone::Info)
            };
            vec![
                device_link(
                    choices,
                    &context.drill_to(
                        Page::Credentials,
                        Page::Devices,
                        ("device", &invitation.device_id),
                    ),
                    &invitation.device_id,
                ),
                locale
                    .text(if invitation.recovery {
                        if invitation.self_service {
                            "Recovery link"
                        } else {
                            "Recovery re-enrollment"
                        }
                    } else if invitation.renewal {
                        "Renewal"
                    } else if invitation.self_service {
                        "Self-service link"
                    } else {
                        "First enrollment"
                    })
                    .to_owned(),
                record_time(invitation.created_at, locale),
                record_time(invitation.expires_at, locale),
                state,
            ]
        }),
        "No invitations match this view.",
    );
    let filter = device_lookup(context, Page::Credentials, choices, "Show credentials");
    let can_issue =
        context.allows(OperatorCapability::IssueInvitation) && context.configured_enrollment;
    let available = match context.filters.device {
        Some(id) => choices
            .data
            .iter()
            .any(|d| d.id == id && can_prepare_invitation(d)),
        None => choices.has_next || choices.data.iter().any(can_prepare_invitation),
    };
    let form = if can_issue && !available {
        format!(
            "<p>{}</p>",
            locale.text(if context.filters.device.is_some() {
                "Invitations are unavailable for this device. Check its current status above."
            } else {
                "No devices are eligible for enrollment or renewal."
            })
        )
    } else if can_issue {
        let ticket_form = format!(
            r#"<form class="rx-stack" method="post" action="/console/credentials/review">{}
            <input type="hidden" name="mode" value="ticket">
            {device_field}
            <label class="rx-field"><span>{lifetime}</span>
              <select class="rx-input" name="ttl_secs">
                <option value="900" selected>{ttl15}</option>
                <option value="1800">{ttl30}</option>
                <option value="3600">{ttl60}</option>
              </select>
            </label>
            <label class="rx-check"><input type="checkbox" name="allow_expired" value="on"><span>{recovery}</span></label>
            <div class="rx-actions"><button class="rx-button rx-primary" type="submit">{submit_link}</button></div></form>"#,
            context.review_fields(Page::Credentials),
            device_field = device_field(context, Page::Credentials, choices, false),
            lifetime = locale.text("Link validity"),
            ttl15 = locale.text("15 minutes (recommended)"),
            ttl30 = locale.text("30 minutes"),
            ttl60 = locale.text("1 hour"),
            recovery = locale
                .text("Allow recovery re-enrollment when all prior certificates have expired"),
            submit_link = locale.text("Create one-click enrollment link"),
        );
        let gen_cmd = "openssl ecparam -name prime256v1 -genkey -noout -out device.key && openssl req -new -key device.key -subj \"/CN=device\" -out device.csr && cat device.csr";
        let advanced_csr_form = format!(
            r#"<details><summary>{adv_title}</summary><div class="rx-stack">
            <p class="rx-muted">{adv_note}</p>
            <div class="rx-field">
              <span>{step1}</span>
              <textarea class="rx-input rx-code" rows="2" readonly spellcheck="false">{gen_cmd}</textarea>
            </div>
            <form class="rx-stack" method="post" action="/console/credentials/review">{}
            <input type="hidden" name="mode" value="csr">
            {device_field_adv}
            <label class="rx-field"><span>{digest}</span><textarea class="rx-input rx-code" name="csr_sha256" rows="4" spellcheck="false" autocomplete="off" placeholder="-----BEGIN CERTIFICATE REQUEST-----&#10;...&#10;-----END CERTIFICATE REQUEST-----" required></textarea><small class="rx-muted">{digest_hint}</small></label>
            <label class="rx-field"><span>{lifetime_sec}</span><input class="rx-input" type="number" name="ttl_secs" min="1" max="3600" value="600" required></label>
            <label class="rx-check"><input type="checkbox" name="allow_expired" value="on"><span>{recovery}</span></label>
            <div class="rx-actions"><button class="rx-button" type="submit">{submit_csr}</button></div></form></div></details>"#,
            context.review_fields(Page::Credentials),
            adv_title = locale.text("Advanced: Pre-approve CSR digest (CLI / mTLS renewal)"),
            adv_note = locale.text("For mTLS certificate renewal or strict out-of-band CSR digest approval."),
            step1 = locale.text("Step 1 — Generate an ECDSA P-256 key and CSR on the device"),
            device_field_adv = device_field(context, Page::Credentials, choices, false),
            digest = locale.text("Step 2 — Paste the PEM CSR (or 64-hex DER SHA-256 digest)"),
            digest_hint = locale.text("PEM CSRs are verified automatically for ECDSA P-256 and hashed in canonical DER form."),
            lifetime_sec = locale.text("Lifetime (seconds)"),
            recovery = locale
                .text("Allow recovery re-enrollment when all prior certificates have expired"),
            submit_csr = locale.text("Review invitation"),
        );
        format!(r#"<div class="rx-stack">{ticket_form}{advanced_csr_form}</div>"#)
    } else if context.configured_enrollment {
        format!(
            "<p>{}</p>",
            locale
                .text("Issuing invitations requires the Issue enrollment invitations permission.")
        )
    } else {
        format!(
            "<p>{}</p>",
            locale.text("The enrollment listener is disabled.")
        )
    };
    let prepare = if can_issue && available {
        let loopback_warn = if context.enrollment_loopback_only {
            format!(
                r#"<p class="rx-notice">{}</p>"#,
                locale.text("Warning: [enrollment].bind is loopback-only. External devices cannot reach /v1/enroll until bound to a reachable LAN or IPv6 address.")
            )
        } else {
            String::new()
        };
        format!(
            r#"<div class="rx-stack"><h3>{title}</h3>
            {loopback_warn}<p class="rx-muted">{note}</p>{form}</div>"#,
            title = locale.text("Issue a device certificate"),
            note = locale.text("Send a one-time link to the device owner. Their browser generates the private key locally and downloads an installable .mobileconfig or .p12 package — no command line needed."),
        )
    } else {
        format!(r#"<div class="rx-muted">{form}</div>"#)
    };
    let can_replace = can_issue && context.allows(OperatorCapability::RevokeDevice);
    let replaceable_devices: Vec<&ConsoleDevice> = choices
        .data
        .iter()
        .filter(|d| can_replace_credentials(d))
        .collect();
    let selected_replaceable = context
        .filters
        .device
        .is_some_and(|id| replaceable_devices.iter().any(|d| d.id == id));
    let replace_available = match context.filters.device {
        Some(_) => selected_replaceable,
        None => !replaceable_devices.is_empty() || choices.has_next,
    };
    let replace_section = if can_replace && replace_available {
        let open_attr = if selected_replaceable { " open" } else { "" };
        let current = context.filters.device.unwrap_or("");
        let mut options = String::new();
        for d in &replaceable_devices {
            let id = escape(&d.id);
            let label = [
                d.display_name.as_deref(),
                d.device_type.as_deref(),
                Some(d.id.as_str()),
            ]
            .into_iter()
            .flatten()
            .map(escape)
            .collect::<Vec<_>>()
            .join(" · ");
            let selected = if current == d.id { " selected" } else { "" };
            let _ = write!(
                options,
                r#"<option value="{id}"{selected}>{label}</option>"#
            );
        }
        let dev_input = if choices.has_next {
            format!(
                r#"<label class="rx-field"><span>{}</span><input class="rx-input rx-code" name="device" value="{}" maxlength="64" required></label>"#,
                locale.text("Device ID"),
                escape(current),
            )
        } else {
            format!(
                r#"<label class="rx-field"><span>{}</span><select class="rx-input" name="device" required><option value="">{}</option>{options}</select></label>"#,
                locale.text("Device"),
                locale.text("Select a device"),
            )
        };
        format!(
            r#"<details id="replace"{open_attr}><summary>{title}</summary><div class="rx-stack">
            <p class="rx-muted">{note}</p>
            <form class="rx-stack" method="post" action="/console/credentials/review">{}
            <input type="hidden" name="mode" value="replace">
            {dev_input}
            <label class="rx-field"><span>{lifetime}</span>
              <select class="rx-input" name="ttl_secs">
                <option value="900" selected>{ttl15}</option>
                <option value="1800">{ttl30}</option>
                <option value="3600">{ttl60}</option>
              </select>
            </label>
            <div class="rx-actions"><button class="rx-button rx-danger" type="submit">{submit}</button></div></form></div></details>"#,
            context.review_fields(Page::Credentials),
            title = locale.text("Lost certificate or wiped device? Revoke old certificate & reissue"),
            note = locale.text("Use this when the physical device is still with its owner, but the certificate file was lost or the OS was reinstalled. Old certificates are revoked immediately while keeping the device active, and a fresh one-time enrollment link is generated. If the physical device itself was stolen or lost, use Enforcement to disable it permanently."),
            lifetime = locale.text("Link validity"),
            ttl15 = locale.text("15 minutes (recommended)"),
            ttl30 = locale.text("30 minutes"),
            ttl60 = locale.text("1 hour"),
            submit = locale.text("Review revocation & replacement link"),
        )
    } else {
        String::new()
    };
    let cert_panel = panel(
        locale,
        "Device certificates",
        &match locale {
            Locale::En => format!(
                "Up to {} per page. Renewal requires a valid certificate. Disabled devices do not need renewal.",
                context.result_limit()
            ),
            Locale::Zh => format!(
                "每页最多 {} 条。续期需要有效的旧证书。已停用的设备无需续期。",
                context.result_limit()
            ),
        },
        &format!("<div class=\"rx-stack\">{filter}{prepare}{replace_section}{certificates}</div>"),
    );

    let rotation = panel(
        locale,
        "Issuer lifecycle",
        "Manage trust files and restart on the administrative host.",
        &format!(
            r#"<ol class="rx-list"><li>{}</li><li>{}</li><li>{}</li></ol>"#,
            locale.text("Add the replacement issuer and verify clients during trust overlap."),
            locale.text("Switch the enrollment signer, then renew and test one device."),
            locale.text(
                "Retire the old trust after migration. Recovery preserves existing revocations."
            ),
        ),
    );
    let invite_panel = panel(
        locale,
        "Enrollment invitations",
        &match locale {
            Locale::En => format!("Showing up to {} records.", context.result_limit()),
            Locale::Zh => format!("最多显示 {} 条记录。", context.result_limit()),
        },
        &format!("{invitations}{}", context.pager()),
    );
    let status = scoped_status(choices, Page::Credentials, context);
    format!("{status}{cert_panel}{invite_panel}{rotation}")
}

pub(super) fn policies(
    policy: Option<&ConsolePolicy>,
    choices: &DeviceChoices,
    nas_policies: Option<&NasPolicyList>,
    nas_history: &[NasPolicyHistoryEntry],
    nas_history_truncated: bool,
    context: &Context<'_>,
) -> String {
    let locale = context.preferences.locale;
    let device = context.filters.device.unwrap_or("");
    let read = device_lookup(context, Page::Policies, choices, "Read policy");
    let status = scoped_status(choices, Page::Policies, context);
    let Some(policy) = policy else {
        let note = if context.filters.device.is_some() {
            "No editable policy is available for this device."
        } else {
            "Choose a device to view its VLAN and revision history."
        };
        return status + &panel(locale, "Current policy", note, &read);
    };

    let current = policy.current;
    let details = device_facts(
        locale,
        device,
        choices.data.iter().find(|item| item.id == device),
        &[
            ("Configured VLAN", current.vlan.to_string()),
            ("Revision", current.version.to_string()),
        ],
    );
    let can_change = context.allows(OperatorCapability::ChangePolicy);
    let change_form = if can_change {
        let expected = hidden("expected_version", &current.version.to_string());
        let target = hidden("device", device);
        format!(
            r#"<form class="rx-actions" method="post" action="/console/policies/review">{}{target}{expected}
            <label class="rx-field"><span>{vlan}</span><input class="rx-input" type="number" min="1" max="4094" name="vlan" inputmode="numeric" required></label>
            <button class="rx-button rx-primary" type="submit">{review}</button></form>"#,
            context.review_fields(Page::Policies),
            vlan = locale.text("New VLAN"),
            review = locale.text("Review change"),
        )
    } else {
        format!(
            "<p class=\"rx-muted\">{}</p>",
            locale.text("Policy changes and rollbacks require the Change policies permission."),
        )
    };
    let current_panel = panel(
        locale,
        "Current policy",
        "This VLAN is evaluated at full authentication. Existing sessions can retain their granted VLAN.",
        &format!("<div class=\"rx-stack\">{read}{details}{change_form}</div>"),
    );
    let history = table(locale,
        &["Revision", "VLAN", "Action"],
        policy.history.iter().map(|revision| {
            let action = if revision.version == current.version {
                locale.badge("Current", Tone::Info)
            } else if revision.version < current.version && can_change {
                let expected = hidden("expected_version", &current.version.to_string());
                let restore = hidden("restore_version", &revision.version.to_string());
                let target = hidden("device", device);
                format!(
                    r#"<form method="post" action="/console/policies/review">{}{target}{expected}{restore}
                    <button class="rx-button rx-quiet" type="submit" aria-label="{aria}">{label}</button></form>"#,
                    context.review_fields(Page::Policies),
                    aria = match locale {
                        Locale::En => format!("Review rollback to revision {}", revision.version),
                        Locale::Zh => format!("确认回滚到版本 {}", revision.version),
                    },
                    label = locale.text("Review rollback"),
                )
            } else {
                String::from("—")
            };
            vec![revision.version.to_string(), revision.vlan.to_string(), action]
        }),
        "No prior policy revisions are recorded.",
    );
    let history = panel(
        locale,
        "Revision history",
        "A rollback records the restored VLAN under a new revision.",
        &format!("{history}{}", context.pager()),
    );
    let overrides = nas_policy_panel(
        device,
        current.vlan,
        nas_policies,
        nas_history,
        nas_history_truncated,
        can_change,
        context,
    );
    format!(r#"{status}<div class="rx-device-grid">{current_panel}{history}</div>{overrides}"#)
}

fn nas_policy_panel(
    device: &str,
    global_vlan: u16,
    nas_policies: Option<&NasPolicyList>,
    nas_history: &[NasPolicyHistoryEntry],
    nas_history_truncated: bool,
    can_change: bool,
    context: &Context<'_>,
) -> String {
    let locale = context.preferences.locale;
    let Some(list) = nas_policies else {
        return String::new();
    };
    let rows = list.entries.iter().map(|entry| {
        let nas = escape(&entry.nas_id);
        let state = match entry.override_policy {
            Some(active) => match locale {
                Locale::En => format!("VLAN {} (revision {})", active.vlan, active.version),
                Locale::Zh => format!("VLAN {}（版本 {}）", active.vlan, active.version),
            },
            None => match locale {
                Locale::En => format!("Device policy (VLAN {global_vlan})"),
                Locale::Zh => format!("设备策略（VLAN {global_vlan}）"),
            },
        };
        let registration = current::enabled(entry.nas_enabled, locale);
        let actions = if can_change {
            let expected = entry.override_policy.map_or(0, |active| active.version);
            let set = format!(
                r#"<form class="rx-actions" method="post" action="/console/policies/nas/review">{}{}{}{}
                <label class="rx-field"><span>{}</span><input class="rx-input" type="number" min="1" max="4094" name="vlan" inputmode="numeric" required></label>
                <button class="rx-button" type="submit" aria-label="{}">{}</button></form>"#,
                context.review_fields(Page::Policies),
                hidden("device", device),
                hidden("nas", &entry.nas_id),
                hidden("expected_version", &expected.to_string()),
                escape(locale.text(if entry.override_policy.is_some() {
                    "New override VLAN"
                } else {
                    "Override VLAN"
                })),
                escape(&match locale {
                    Locale::En => format!("Review NAS override for {}", entry.nas_id),
                    Locale::Zh => format!("审核 {} 的 NAS 覆盖策略", entry.nas_id),
                }),
                escape(locale.text("Review override")),
            );
            let clear = entry.override_policy.map_or_else(String::new, |_| {
                format!(
                    r#"<form method="post" action="/console/policies/nas/review">{}{}{}{}{}
                    <button class="rx-button rx-quiet" type="submit" aria-label="{}">{}</button></form>"#,
                    context.review_fields(Page::Policies),
                    hidden("device", device),
                    hidden("nas", &entry.nas_id),
                    hidden("expected_version", &expected.to_string()),
                    hidden("operation", "clear"),
                    escape(&match locale {
                        Locale::En => format!("Review clearing the NAS override for {}", entry.nas_id),
                        Locale::Zh => format!("审核清除 {} 的 NAS 覆盖策略", entry.nas_id),
                    }),
                    escape(locale.text("Review clear")),
                )
            });
            format!("{set}{clear}")
        } else {
            String::from("—")
        };
        vec![format!("<code>{nas}</code>"), registration, escape(&state), actions]
    });
    let nas_filter = context.filters.nas;
    let filter_form = format!(
        r#"<form class="rx-actions rx-inventory-filter" method="get" action="{}">{}{}
        <label class="rx-field"><span>{}</span><input class="rx-input" type="search" name="nas" maxlength="64" value="{}" placeholder="{}"></label>
        <button class="rx-button" type="submit">{}</button>{}</form>"#,
        Page::Policies.path(),
        hidden("device", device),
        context.limit_field(),
        escape(locale.text("Filter NAS by ID")),
        escape(nas_filter.unwrap_or("")),
        escape(locale.text("Part of a NAS ID")),
        escape(locale.text("Filter NAS")),
        if nas_filter.is_some() {
            link(
                &Filters {
                    nas: None,
                    history_page: None,
                    ..context.filters
                }
                .href(Page::Policies, &[]),
                locale.text("Show all NAS devices"),
                "rx-button rx-quiet",
            )
        } else {
            String::new()
        },
    );
    let mut body = filter_form;
    body.push_str(&table(
        locale,
        &[
            "Switch or access point",
            "Registration",
            "Effective VLAN on this NAS",
            "Action",
        ],
        rows,
        if nas_filter.is_some() {
            "No registered NAS devices match this filter."
        } else {
            "No NAS devices are registered."
        },
    ));
    if list.truncated {
        body.push_str(&format!(
            "<p class=\"rx-muted\">{}</p>",
            escape(locale.text(
                "Only the first 100 matching NAS devices are listed. Narrow the NAS filter to reach others."
            ))
        ));
    }
    let history_headers: &[&str] = if can_change {
        &[
            "Switch or access point",
            "Revision",
            "VLAN",
            "State",
            "Action",
        ]
    } else {
        &["Switch or access point", "Revision", "VLAN", "State"]
    };
    let history = table(
        locale,
        history_headers,
        nas_history.iter().map(|entry| {
            let (label, tone) = match entry.state {
                radix_store::NasPolicyHistoryState::Active => ("Active", Tone::Info),
                radix_store::NasPolicyHistoryState::Superseded => ("Superseded", Tone::Neutral),
                radix_store::NasPolicyHistoryState::Cleared => ("Cleared", Tone::Warn),
            };
            let mut cells = vec![
                format!("<code>{}</code>", escape(&entry.nas_id)),
                entry.version.to_string(),
                entry.vlan.to_string(),
                locale.badge(label, tone),
            ];
            if can_change {
                // The revision in effect cannot be restored to itself. The expected
                // revision pins the override state shown on this page, so a change
                // made after the page was loaded conflicts at review time.
                let restorable = entry.active_version != Some(entry.version);
                cells.push(if restorable {
                    format!(
                        r#"<form method="post" action="/console/policies/nas/review">{}{}{}{}{}{}
                        <button class="rx-button rx-quiet" type="submit" aria-label="{}">{}</button></form>"#,
                        context.review_fields(Page::Policies),
                        hidden("device", device),
                        hidden("nas", &entry.nas_id),
                        hidden(
                            "expected_version",
                            &entry.active_version.unwrap_or(0).to_string()
                        ),
                        hidden("restore_version", &entry.version.to_string()),
                        hidden("operation", "rollback"),
                        escape(&match locale {
                            Locale::En => format!(
                                "Review restoring revision {} of the NAS override for {}",
                                entry.version, entry.nas_id
                            ),
                            Locale::Zh => format!(
                                "审核将 {} 的 NAS 覆盖策略恢复到版本 {}",
                                entry.nas_id, entry.version
                            ),
                        }),
                        escape(locale.text("Review restore")),
                    )
                } else {
                    String::from("—")
                });
            }
            cells
        }),
        "No per-NAS override revisions are recorded.",
    );
    let history_page = context.filters.history_page.unwrap_or(1);
    let history_link = |number: u32, label: &str| {
        link(
            &Filters {
                history_page: (number > 1).then_some(number),
                ..context.filters
            }
            .href(Page::Policies, &[]),
            locale.text(label),
            "rx-button rx-quiet",
        )
    };
    let mut history_pager = String::new();
    if history_page > 1 {
        history_pager.push_str(&history_link(history_page - 1, "Newer revisions"));
    }
    if nas_history_truncated {
        history_pager.push_str(&history_link(history_page + 1, "Older revisions"));
    }
    if !history_pager.is_empty() {
        history_pager = format!(
            "<nav class=\"rx-actions\" aria-label=\"{}\">{history_pager}</nav>",
            escape(locale.text("Per-NAS override history pages")),
        );
    }
    let history = format!("{history}{history_pager}");
    body.push_str(&format!(
        "<h3 class=\"rx-subheading\">{}</h3><p class=\"rx-muted\">{}</p>{history}",
        escape(locale.text("Per-NAS override history")),
        escape(locale.text(
            if can_change {
                "Recorded override revisions, newest first, 100 per page. Cleared revisions stay recorded. Restoring an earlier revision records its VLAN under a new revision."
            } else {
                "Recorded override revisions, newest first, 100 per page. Cleared revisions stay recorded."
            },
        )),
    ));
    if !can_change {
        body.push_str(&format!(
            "<p class=\"rx-muted\">{}</p>",
            escape(locale.text("Per-NAS override changes require the Change policies permission.")),
        ));
    }
    panel(
        locale,
        "Per-NAS VLAN overrides",
        "An override replaces the device VLAN only when this device authenticates through that NAS. Clearing it restores the device policy.",
        &body,
    )
}

pub(super) fn enforcement(
    evidence: &ConsoleEnforcement,
    choices: &DeviceChoices,
    context: &Context<'_>,
) -> String {
    let locale = context.preferences.locale;
    let target = context.filters.device.unwrap_or("");
    let device = choices.data.iter().find(|item| item.id == target);
    let summary = device.map_or_else(String::new, |device| {
        device_facts(
            locale,
            target,
            Some(device),
            &[
                (
                    "Local device status",
                    current::enabled(device.active, locale),
                ),
                (
                    "Revoked certificates",
                    device.revoked_credentials.to_string(),
                ),
                ("Open accounting bindings", device.open_bindings.to_string()),
            ],
        )
    });
    let lookup = device_lookup(context, Page::Enforcement, choices, "Show evidence");
    let review = if context.allows(OperatorCapability::RevokeDevice) {
        let reason = select(
            locale,
            "reason",
            "Reason",
            "lost",
            &[
                ("lost", "Lost"),
                ("compromised", "Compromised"),
                ("retired", "Retired"),
            ],
        );
        format!(
            r#"<details><summary>{action}</summary>
            <form class="rx-actions" method="post" action="/console/enforcement/review">{}
            {device_field}{reason}
            <button class="rx-button rx-danger" type="submit">{submit}</button></form></details>"#,
            context.review_fields(Page::Enforcement),
            action = locale.text("Revoke device access"),
            device_field = device_field(context, Page::Enforcement, choices, false),
            submit = locale.text("Review revocation"),
        )
    } else {
        String::new()
    };
    let case = panel(
        locale,
        "Device case",
        "Revocation durably denies new authentication for the exact device.",
        &format!("<div class=\"rx-stack\">{lookup}{summary}{review}</div>"),
    );
    let observation_row =
        |label: &str, missing: &str, obs: Option<&radix_store::ObservationRecord>| {
            let (badge, source) = match obs {
                Some(record) => {
                    use radix_store::ObservationOutcome;
                    let (text, tone) = match record.outcome {
                        ObservationOutcome::Ack => ("Ack", Tone::Info),
                        ObservationOutcome::Nak => ("Nak", Tone::Warn),
                        ObservationOutcome::Timeout => ("Timeout", Tone::Warn),
                        ObservationOutcome::Unavailable => ("Unavailable", Tone::Warn),
                        ObservationOutcome::Removed => ("Removed", Tone::Good),
                        ObservationOutcome::StillPresent => ("Still present", Tone::Bad),
                        ObservationOutcome::Blocked => ("Blocked", Tone::Good),
                        ObservationOutcome::Reachable => ("Reachable", Tone::Bad),
                        ObservationOutcome::Unknown => ("Unknown", Tone::Neutral),
                    };
                    let src = match &record.transport {
                        Some(transport) => format!(
                            "{} ({}) · {}",
                            escape(&record.source),
                            escape(transport),
                            record_time(record.observed_at, locale)
                        ),
                        None => format!(
                            "{} · {}",
                            escape(&record.source),
                            record_time(record.observed_at, locale)
                        ),
                    };
                    (locale.badge(text, tone), src)
                }
                None => (
                    locale.badge("Unknown", Tone::Neutral),
                    locale.text(missing).to_owned(),
                ),
            };
            vec![locale.text(label).to_owned(), badge, source]
        };
    let live_status = table(
        locale,
        &["Evidence", "Status", "Source"],
        [
            observation_row(
                "Disconnect reply",
                "No verified reply in this console",
                evidence.summary.disconnect_reply.as_ref(),
            ),
            observation_row(
                "NAS session removal",
                "Requires independent NAS observation",
                evidence.summary.nas_session_removal.as_ref(),
            ),
            observation_row(
                "IPv4 endpoint traffic",
                "Requires independent IPv4 probes",
                evidence.summary.endpoint_ipv4_probe.as_ref(),
            ),
            observation_row(
                "IPv6 endpoint traffic",
                "Requires independent IPv6 probes",
                evidence.summary.endpoint_ipv6_probe.as_ref(),
            ),
        ],
        "",
    );
    let cli_hint = if !target.is_empty() {
        let cert_id = evidence
            .revocations
            .first()
            .map_or("<CERT_ID>", |r| r.certificate_id.as_str());
        let cmd = format!(
            "radix-server disconnect-session --config radix.toml --transport udp\n\
radix-server record-observation --database <DB_PATH> --device {target} --cert {cert_id} \\\n  --kind nas_session_removal --outcome removed --source <NAS_ID>"
        );
        format!(
            r#"<details><summary>{}</summary><textarea class="rx-input rx-code" rows="4" readonly spellcheck="false">{}</textarea></details>"#,
            locale.text("Host CLI commands for disconnect and evidence"),
            escape(&cmd),
        )
    } else {
        String::new()
    };
    let live = panel(
        locale,
        "Live enforcement evidence",
        "Use the trusted NAS management path and endpoint probes to verify the outcome.",
        &format!("<div class=\"rx-stack\">{live_status}{cli_hint}</div>"),
    );
    let can_audit = context.allows(OperatorCapability::Audit);
    let commit_fields: &[&str] = if can_audit {
        &["Device", "Status", "Reason", "Operator", "Committed at"]
    } else {
        &["Device", "Status", "Committed at"]
    };
    let devices = table(
        locale,
        commit_fields,
        evidence.devices.iter().map(|entry| {
            let mut row = vec![
                device_link(
                    choices,
                    &context.drill_to(
                        Page::Enforcement,
                        Page::Enforcement,
                        ("device", &entry.target_id),
                    ),
                    &entry.target_id,
                ),
                locale.badge("Committed", Tone::Neutral),
            ];
            if can_audit {
                row.extend([
                    revocation_reason(locale, &entry.reason),
                    escape(&entry.actor),
                ]);
            }
            row.push(record_time(entry.created_at, locale));
            row
        }),
        "No device disable transactions are recorded in this view.",
    );
    let certificate_fields: &[&str] = if can_audit {
        &[
            "Device",
            "Certificate",
            "Reason",
            "Revoked at",
            "Queued at",
            "Open bindings",
        ]
    } else {
        &[
            "Device",
            "Certificate",
            "Revoked at",
            "Queued at",
            "Open bindings",
        ]
    };
    let revocations = table(
        locale,
        certificate_fields,
        evidence.revocations.iter().map(|entry| {
            let mut row = vec![
                device_link(
                    choices,
                    &context.drill_to(
                        Page::Enforcement,
                        Page::Enforcement,
                        ("device", &entry.device_id),
                    ),
                    &entry.device_id,
                ),
                code(&entry.certificate_id),
            ];
            if can_audit {
                row.push(revocation_reason(locale, &entry.reason));
            }
            row.extend([
                record_time(entry.revoked_at, locale),
                entry.queued_at.map_or_else(
                    || locale.text("No retained record").to_owned(),
                    |seconds| record_time(seconds, locale),
                ),
                entry.open_bindings.to_string(),
            ]);
            row
        }),
        "No certificate revocations are recorded in this view.",
    );
    let devices = panel(locale, "Local revocation commits", "", &devices);
    let revocations = panel(
        locale,
        "Certificate revocations",
        "",
        &format!("{revocations}{}", context.pager()),
    );
    let status = scoped_status(choices, Page::Enforcement, context);
    format!(r#"{status}<div class="rx-device-grid">{case}{live}</div>{devices}{revocations}"#)
}

fn scoped_status(choices: &DeviceChoices, page: Page, context: &Context<'_>) -> String {
    choices
        .data
        .iter()
        .find(|device| Some(device.id.as_str()) == context.filters.device)
        .map_or_else(String::new, |device| current::scoped(device, page, context))
}

fn device_link(choices: &DeviceChoices, href: &str, id: &str) -> String {
    let Some(device) = choices.data.iter().find(|device| device.id == id) else {
        return link(href, id, "rx-code");
    };
    let mut label = match &device.display_name {
        Some(name) => link(href, name, ""),
        None => link(href, id, "rx-code"),
    };
    if let Some(kind) = &device.device_type {
        let _ = write!(
            label,
            r#"<span class="rx-muted"> · {}</span>"#,
            escape(kind)
        );
    }
    if device.display_name.is_some() {
        let _ = write!(label, r#"<br><span class="rx-muted">{}</span>"#, code(id));
    }
    label
}

fn device_facts(
    locale: Locale,
    id: &str,
    device: Option<&ConsoleDevice>,
    fields: &[(&str, String)],
) -> String {
    let mut rows = Vec::new();
    if let Some(name) = device.and_then(|item| item.display_name.as_deref()) {
        rows.push(("Device name", escape(name)));
    }
    if let Some(kind) = device.and_then(|item| item.device_type.as_deref()) {
        rows.push(("Device type", escape(kind)));
    }
    rows.push(("Device ID", code(id)));
    rows.extend_from_slice(fields);
    facts(locale, &rows)
}

fn device_field(
    context: &Context<'_>,
    page: Page,
    choices: &DeviceChoices,
    optional: bool,
) -> String {
    let locale = context.preferences.locale;
    let current = context.filters.device.unwrap_or("");
    let required = if optional { "" } else { " required" };
    let placeholder = locale.text(if optional {
        "All devices"
    } else {
        "Select a device"
    });
    let invitation = page == Page::Credentials && !optional;
    let mut options = String::new();
    for device in &choices.data {
        if (page == Page::Policies
            && !(device.active && device.owner_active && device.policy_version.is_some()))
            || (invitation && !can_prepare_invitation(device))
        {
            continue;
        }
        // Names may be duplicated. Display the exact ID and use it as the sole submitted value.
        let id = escape(&device.id);
        let label = [
            device.display_name.as_deref(),
            device.device_type.as_deref(),
            Some(device.id.as_str()),
        ]
        .into_iter()
        .flatten()
        .map(escape)
        .collect::<Vec<_>>()
        .join(" · ");
        if choices.has_next {
            let _ = write!(options, r#"<option value="{id}" label="{label}"></option>"#);
        } else {
            let selected = if current == device.id {
                " selected"
            } else {
                ""
            };
            let _ = write!(
                options,
                r#"<option value="{id}"{selected}>{label}</option>"#
            );
        }
    }
    if choices.has_next {
        let list = if optional {
            "device-filter"
        } else {
            "device-target"
        };
        format!(
            r#"<label class="rx-field"><span>{}</span>
            <input class="rx-input" name="device" list="{list}" value="{}" placeholder="{placeholder}" title="{}" autocomplete="off" spellcheck="false"{required}>
            <datalist id="{list}">{options}</datalist></label>"#,
            locale.text("Device name, type or ID"),
            escape(current),
            locale.text("Find a device by name, type or ID, then select a match."),
        )
    } else {
        format!(
            r#"<label class="rx-field"><span>{}</span>
            <select class="rx-select" name="device"{required}><option value="">{placeholder}</option>{options}</select></label>"#,
            locale.text("Device"),
        )
    }
}

fn device_lookup(
    context: &Context<'_>,
    page: Page,
    choices: &DeviceChoices,
    submit: &str,
) -> String {
    let locale = context.preferences.locale;
    let optional = page != Page::Policies;
    let clear = if optional && context.filters.device.is_some() {
        link(page.path(), locale.text("Show all"), "rx-button rx-quiet")
    } else {
        String::new()
    };
    let more = if choices.has_next {
        format!(
            r#"<p class="rx-muted">{} {}</p>"#,
            locale.text("Only the first 50 devices are suggested. Enter the exact ID or search the inventory for other devices."),
            link(Page::Devices.path(), locale.text("Search devices"), ""),
        )
    } else {
        String::new()
    };
    format!(
        r#"<form class="rx-actions rx-inventory-filter" method="get" action="{}">{limit}{field}
        <button class="rx-button" type="submit">{}</button>{clear}</form>{more}"#,
        page.path(),
        escape(locale.text(submit)),
        field = device_field(context, page, choices, optional),
        limit = context.limit_field(),
    )
}

pub(super) fn review(review: Review, confirmation: &str, context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
    let (page, title, readback, effect, submit, danger, device) = match review {
        Review::Policy {
            device,
            expected_version,
            current_vlan,
            proposed_vlan,
            restore_version,
        } => {
            let mut details = vec![
                ("Expected revision", expected_version.to_string()),
                ("Configured VLAN", current_vlan.to_string()),
                ("Proposed VLAN", proposed_vlan.to_string()),
            ];
            if let Some(revision) = restore_version {
                details.push(("Restore revision", revision.to_string()));
            }
            if let Some(next) = expected_version.checked_add(1) {
                details.push(("Proposed revision", next.to_string()));
            }
            (
                Page::Policies,
                if restore_version.is_some() {
                    "Review policy rollback"
                } else {
                    "Review policy change"
                },
                device_facts(locale, &device.id, Some(&device), &details),
                "The policy is checked again at commit. A successful change applies on the next full authentication.",
                if restore_version.is_some() {
                    "Apply rollback"
                } else {
                    "Apply policy change"
                },
                false,
                device,
            )
        }
        Review::NasPolicy {
            device,
            nas_id,
            nas_enabled,
            expected_version,
            current,
            global_vlan,
            change,
        } => {
            let clear = matches!(change, NasPolicyChange::Clear);
            let rollback = matches!(change, NasPolicyChange::Rollback(_));
            let mut details = vec![
                ("Switch or access point", code(nas_id.as_str())),
                ("Registration", current::enabled(nas_enabled, locale)),
                ("Device policy VLAN", global_vlan.to_string()),
                (
                    "Current override",
                    current.map_or_else(
                        || escape(locale.text("None")),
                        |active| format!("VLAN {} (revision {})", active.vlan, active.version),
                    ),
                ),
                ("Expected revision", expected_version.to_string()),
            ];
            match change {
                NasPolicyChange::Set(vlan) => {
                    details.push(("Proposed override VLAN", vlan.to_string()));
                }
                NasPolicyChange::Clear => {
                    details.push((
                        "Proposed override VLAN",
                        escape(locale.text("None; the device policy applies")),
                    ));
                }
                NasPolicyChange::Rollback(restore_version) => {
                    details.push(("Restore revision", restore_version.to_string()));
                }
            }
            (
                Page::Policies,
                if clear {
                    "Review clearing a per-NAS VLAN override"
                } else if rollback {
                    "Review restoring an earlier per-NAS VLAN override"
                } else {
                    "Review per-NAS VLAN override"
                },
                device_facts(locale, &device.id, Some(&device), &details),
                "The override and its revision are checked again at commit. A successful change applies on the next full authentication through this NAS only.",
                if clear {
                    "Clear override"
                } else if rollback {
                    "Restore override revision"
                } else {
                    "Apply override"
                },
                clear,
                device,
            )
        }
        Review::Invitation {
            device,
            csr_sha256,
            ttl_secs,
            renewal,
            recovery,
        } => {
            let mut details = Vec::new();
            if let Some(ref digest) = csr_sha256 {
                details.push(("Verified signing request digest", code(digest)));
            } else {
                details.push((
                    "Enrollment mode",
                    escape(locale.text("One-time self-service link (key generated on device)")),
                ));
            }
            details.push(("Lifetime (seconds)", ttl_secs.to_string()));
            let effect = if csr_sha256.is_none() {
                if recovery {
                    "All prior certificates for this device have expired. The one-time link lets the owner generate a fresh P-256 key in their browser and download an installer once."
                } else {
                    "The one-time link lets the owner open a web page, generate a private key locally in their browser, and download an installable .mobileconfig or .p12 certificate package."
                }
            } else if recovery {
                "All prior certificates for this unrevoked device have expired. Only the exact reviewed signing request can redeem this recovery invitation."
            } else if renewal {
                "The device must present its current valid credential and the exact reviewed signing request."
            } else {
                "Only the exact reviewed signing request can redeem the invitation."
            };
            (
                Page::Credentials,
                if recovery {
                    "Review recovery invitation"
                } else if renewal {
                    "Review renewal invitation"
                } else {
                    "Review enrollment invitation"
                },
                device_facts(locale, &device.id, Some(&device), &details),
                effect,
                "Issue invitation",
                false,
                device,
            )
        }
        Review::ReplaceCredential { device, ttl_secs } => (
            Page::Credentials,
            "Review certificate replacement",
            device_facts(
                locale,
                &device.id,
                Some(&device),
                &[
                    (
                        "Owner",
                        format!(
                            "{} ({})",
                            escape(&device.owner_username),
                            code(&device.owner_id)
                        ),
                    ),
                    (
                        "Current usable certificates to revoke",
                        device.usable_credentials.to_string(),
                    ),
                    ("Lifetime (seconds)", ttl_secs.to_string()),
                ],
            ),
            "All active certificates for this owner on this device will be revoked immediately (reason: lost) and queued for disconnect, while keeping the device active so the owner can enroll a new certificate using the one-time link. If the physical device was stolen or lost, cancel and revoke the device permanently under Enforcement instead.",
            "Revoke old certificates & issue new link",
            true,
            device,
        ),
        Review::Revocation { device, reason } => (
            Page::Enforcement,
            "Review local revocation",
            device_facts(
                locale,
                &device.id,
                Some(&device),
                &[(
                    "Reason",
                    locale
                        .text(match reason {
                            RevocationReason::Lost => "Lost",
                            RevocationReason::Compromised => "Compromised",
                            RevocationReason::Retired => "Retired",
                        })
                        .to_owned(),
                )],
            ),
            "Revocation is permanent. The transaction denies future authentication. NAS removal and endpoint traffic require separate evidence.",
            "Revoke device",
            true,
            device,
        ),
    };
    let fallback = url(page, &[("device", &device.id)]);
    let cancel = context.back_to(page, &fallback);
    let back = context
        .back
        .map_or_else(String::new, |target| hidden("back", &target.href()));
    let tone = if danger { "rx-danger" } else { "rx-primary" };
    let reviewed = hidden("confirmation", confirmation);
    panel(
        locale,
        title,
        "",
        &format!(
            r#"<div class="rx-stack">{readback}<p class="rx-notice">{effect}</p>
            <form class="rx-actions" method="post" action="{}/apply" data-console-submit-once>{}{reviewed}{back}
            {cancel}<button class="rx-button {tone}" type="submit">{submit}</button></form></div>"#,
            page.path(),
            context.csrf(),
            effect = locale.text(effect),
            submit = locale.text(submit),
        ),
    )
}

pub(super) fn invitation(
    device: &str,
    token: &str,
    ttl_secs: u64,
    self_service: bool,
    replaced_revoked: Option<u64>,
    console_origin: &str,
    context: &Context<'_>,
) -> String {
    let locale = context.preferences.locale;
    let mut fact_rows = vec![
        ("Device ID", code(device)),
        ("Lifetime (seconds)", ttl_secs.to_string()),
    ];
    if let Some(count) = replaced_revoked {
        fact_rows.push(("Previous certificates revoked", count.to_string()));
    }
    let status = facts(locale, &fact_rows);
    let close = context.back_to(
        Page::Credentials,
        &url(Page::Credentials, &[("device", device)]),
    );
    let enroll_url = context
        .enrollment_url
        .unwrap_or("https://<SERVER>:<PORT>/v1/enroll");
    let wpa_conf = "ctrl_interface=/run/wpa_supplicant\nap_scan=0\nnetwork={\n  key_mgmt=IEEE8021X\n  eap=TLS\n  identity=\"anonymous@radix.local\"\n  ca_cert=\"/etc/radix/ca.pem\"\n  client_cert=\"/etc/radix/device.pem\"\n  private_key=\"/etc/radix/device.key\"\n  eapol_flags=0\n}";
    if self_service {
        let share_url = format!("{console_origin}/enroll#{token}");
        let qr_markup = super::super::qr::svg(&share_url).unwrap_or_default();
        let headless_cmd = format!(
            "openssl ecparam -name prime256v1 -genkey -noout -out device.key && \\\nopenssl req -new -key device.key -subj \"/CN={device}\" -outform DER -out device.csr.der && \\\ncurl --cacert ca.pem -X POST {enroll_url} -H \"Authorization: Bearer {token}\" -H \"Content-Type: application/pkcs10\" --data-binary @device.csr.der -o device.der && \\\nopenssl x509 -inform DER -in device.der -out device.pem"
        );
        return panel(
            locale,
            "Enrollment link ready",
            "Send this one-time link or QR code to the device owner. It is shown only once and expires automatically.",
            &format!(
                r#"<div class="rx-stack">{status}
                <div class="rx-field">
                  <span>{link_label}</span>
                  <textarea id="rx-share-link" class="rx-input rx-code" rows="2" readonly spellcheck="false" autocomplete="off">{share_url}</textarea>
                  <div class="rx-actions">
                    <button class="rx-button rx-primary" type="button" data-copy-target="rx-share-link" data-copied="{copied}">{copy_btn}</button>
                    <a class="rx-button" href="/console/ca.pem" download="radix-ca.pem">{ca_dl}</a>
                  </div>
                </div>
                <div class="rx-field"><span>{qr_label}</span><div>{qr_markup}</div></div>
                <details><summary>{headless_title}</summary><div class="rx-stack">
                  <p class="rx-muted">{headless_note}</p>
                  <textarea id="rx-headless-cmd" class="rx-input rx-code" rows="5" readonly spellcheck="false">{headless_cmd}</textarea>
                  <div class="rx-actions"><button class="rx-button rx-quiet" type="button" data-copy-target="rx-headless-cmd" data-copied="{copied}">{copy_cmd}</button></div>
                  <label class="rx-field"><span>{wpa_label}</span><textarea class="rx-input rx-code" rows="9" readonly spellcheck="false">{wpa_conf}</textarea></label>
                </div></details>
                <div class="rx-actions">{close}</div></div>"#,
                share_url = escape(&share_url),
                headless_cmd = escape(&headless_cmd),
                wpa_conf = escape(wpa_conf),
                link_label = locale.text("One-click self-enrollment link (send to device owner)"),
                copy_btn = locale.text("Copy enrollment link"),
                copied = escape(locale.text("Copied!")),
                ca_dl = locale.text("Download CA certificate (ca.pem)"),
                qr_label = locale.text("Or scan with phone / tablet / laptop camera"),
                headless_title = locale.text("Headless Linux / Raspberry Pi: single-command enrollment"),
                headless_note = locale.text("Copy ca.pem to the device first, then run this single command — no CSR copy-paste needed."),
                copy_cmd = locale.text("Copy command"),
                wpa_label = locale.text("Wired 802.1X wpa_supplicant.conf template"),
            ),
        );
    }
    let curl_cmd = format!(
        "openssl req -in device.csr -outform DER -out device.csr.der && \\\ncurl --cacert ca.pem -X POST {enroll_url} \\\n  -H \"Authorization: Bearer {token}\" \\\n  -H \"Content-Type: application/pkcs10\" \\\n  --data-binary @device.csr.der \\\n  -o device.der && openssl x509 -inform DER -in device.der -out device.pem"
    );
    panel(
        locale,
        "Invitation issued",
        "Copy the token now and deliver it privately to the intended device. It is displayed in this response only.",
        &format!(
            r#"<div class="rx-stack">{status}
            <label class="rx-field"><span>{token_label}</span>
            <textarea class="rx-input rx-code" rows="2" readonly spellcheck="false" autocomplete="off">{}</textarea></label>
            <div class="rx-actions"><a class="rx-button" href="/console/ca.pem" download="radix-ca.pem">{ca_dl}</a></div>
            <label class="rx-field"><span>{curl_label}</span>
            <textarea class="rx-input rx-code" rows="5" readonly spellcheck="false">{}</textarea></label>
            <label class="rx-field"><span>{wpa_label}</span>
            <textarea class="rx-input rx-code" rows="9" readonly spellcheck="false">{}</textarea></label>
            <div class="rx-actions">{close}</div></div>"#,
            escape(token),
            escape(&curl_cmd),
            escape(wpa_conf),
            token_label = locale.text("Invitation token"),
            ca_dl = locale.text("Download CA certificate (ca.pem)"),
            curl_label =
                locale.text("Step 3 — Run on the device to redeem certificate (DER -> PEM)"),
            wpa_label = locale.text("Wired 802.1X wpa_supplicant.conf template"),
        ),
    )
}

pub(super) fn revocation_reason(locale: Locale, value: &str) -> String {
    if locale == Locale::En {
        return escape(value);
    }
    escape(match value {
        "lost" => locale.text("Lost"),
        "compromised" => locale.text("Compromised"),
        "retired" => locale.text("Retired"),
        other => other,
    })
}
