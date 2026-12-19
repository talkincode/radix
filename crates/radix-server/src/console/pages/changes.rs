use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) fn credentials(data: &ConsoleEnrollment, context: &Context<'_>) -> String {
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
            "Valid from (UTC)",
            "Expires (UTC)",
            "Recorded status",
        ],
        data.certificates.iter().map(|certificate| {
            let state = if certificate.revoked_at.is_some() {
                locale.badge("Revoked", Tone::Bad)
            } else if now.is_some_and(|now| certificate.not_after <= now) {
                locale.badge("Expired", Tone::Bad)
            } else if now.is_some_and(|now| certificate.not_before > now) {
                locale.badge("Not yet valid", Tone::Warn)
            } else if now.is_some_and(|now| certificate.not_after - now <= 7 * 86_400) {
                locale.badge("Expiring soon", Tone::Warn)
            } else {
                locale.badge("Stored", Tone::Neutral)
            };
            vec![
                link(
                    &context.drill_to(
                        Page::Credentials,
                        Page::Devices,
                        ("device", &certificate.device_id),
                    ),
                    &certificate.device_id,
                    "rx-code",
                ),
                code(&certificate.id),
                code(&certificate.issuer_id),
                timestamp(locale, certificate.not_before),
                timestamp(locale, certificate.not_after),
                state,
            ]
        }),
        "No certificates match this view.",
    );
    let invitations = table(
        locale,
        &[
            "Device",
            "Purpose",
            "Created (UTC)",
            "Expires (UTC)",
            "Status",
        ],
        data.invitations.iter().map(|invitation| {
            let state = if invitation.issued_at.is_some() {
                locale.badge("Redeemed", Tone::Good)
            } else if now.is_some_and(|now| invitation.expires_at <= now) {
                locale.badge("Expired", Tone::Neutral)
            } else {
                locale.badge("Pending", Tone::Info)
            };
            vec![
                link(
                    &context.drill_to(
                        Page::Credentials,
                        Page::Devices,
                        ("device", &invitation.device_id),
                    ),
                    &invitation.device_id,
                    "rx-code",
                ),
                locale
                    .text(if invitation.renewal {
                        "Renewal"
                    } else {
                        "First enrollment"
                    })
                    .to_owned(),
                timestamp(locale, invitation.created_at),
                timestamp(locale, invitation.expires_at),
                state,
            ]
        }),
        "No invitations match this view.",
    );
    let device = context.filters.device.unwrap_or("");
    let filter = device_lookup(context, Page::Credentials, device, "Show credentials", true);
    let cert_panel = panel(
        locale,
        "Device certificates",
        &match locale {
            Locale::En => format!(
                "Showing up to {} records. Current issuer trust and endpoint admission are evaluated independently.",
                context.result_limit()
            ),
            Locale::Zh => format!(
                "最多显示 {} 条记录。分别评估当前签发者信任和端点准入。",
                context.result_limit()
            ),
        },
        &format!("<div class=\"rx-stack\">{filter}{certificates}</div>"),
    );

    let can_issue =
        context.allows(OperatorCapability::IssueInvitation) && context.configured_enrollment;
    let form = if can_issue {
        format!(
            r#"<form class="rx-stack" method="post" action="/console/credentials/review">{}
            <label class="rx-field"><span>{device_label}</span><input class="rx-input" name="device" value="{}" spellcheck="false" required></label>
            <label class="rx-field"><span>{digest}</span><input class="rx-input rx-code" name="csr_sha256" minlength="64" maxlength="64" pattern="[0-9a-fA-F]{{64}}" spellcheck="false" autocomplete="off" required></label>
            <label class="rx-field"><span>{lifetime}</span><input class="rx-input" type="number" name="ttl_secs" min="1" max="3600" value="600" required></label>
            <div class="rx-actions"><button class="rx-button rx-primary" type="submit">{submit}</button></div></form>"#,
            context.review_fields(Page::Credentials),
            escape(device),
            device_label = locale.text("Device ID"),
            digest = locale.text("Verified signing request digest (SHA-256)"),
            lifetime = locale.text("Lifetime (seconds)"),
            submit = locale.text("Review invitation"),
        )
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
    let prepare = panel(
        locale,
        "Prepare an invitation",
        "Verify the owner, exact device ID and signing request digest through a trusted channel.",
        &form,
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
    if can_issue {
        format!("<div class=\"rx-grid\">{prepare}{rotation}</div>{cert_panel}{invite_panel}")
    } else {
        format!("{cert_panel}{invite_panel}<div class=\"rx-grid\">{prepare}{rotation}</div>")
    }
}

pub(super) fn policies(policy: Option<&ConsolePolicy>, context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
    let device = context.filters.device.unwrap_or("");
    let read = device_lookup(context, Page::Policies, device, "Read policy", false);
    let Some(policy) = policy else {
        return panel(
            locale,
            "Current policy",
            "Enter the exact, case-sensitive device ID from trusted provisioning records.",
            &read,
        );
    };

    let current = policy.current;
    let details = facts(
        locale,
        &[
            ("Device ID", code(device)),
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
                        Locale::Zh => format!("审核回滚至修订 {}", revision.version),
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
    format!("{current_panel}{history}")
}

pub(super) fn enforcement(
    evidence: &ConsoleEnforcement,
    device: Option<&ConsoleDevice>,
    context: &Context<'_>,
) -> String {
    let locale = context.preferences.locale;
    let target = context.filters.device.unwrap_or("");
    let summary = device.map_or_else(String::new, |device| {
        facts(
            locale,
            &[
                ("Device ID", code(&device.id)),
                (
                    "Local device status",
                    if device.active {
                        locale.badge("Active", Tone::Neutral)
                    } else {
                        locale.badge("Disabled", Tone::Bad)
                    },
                ),
                (
                    "Revoked certificates",
                    device.revoked_credentials.to_string(),
                ),
                ("Open accounting bindings", device.open_bindings.to_string()),
            ],
        )
    });
    let lookup = device_lookup(context, Page::Enforcement, target, "Show evidence", true);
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
            r#"<form class="rx-actions" method="post" action="/console/enforcement/review">{}
            <label class="rx-field"><span>{device_label}</span><input class="rx-input" name="device" value="{}" spellcheck="false" required></label>{reason}
            <button class="rx-button rx-danger" type="submit">{submit}</button></form>"#,
            context.review_fields(Page::Enforcement),
            escape(target),
            device_label = locale.text("Exact device ID"),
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
    let live_status = table(
        locale,
        &["Evidence", "Status", "Source"],
        [
            ("Disconnect reply", "No verified reply in this console"),
            (
                "NAS session removal",
                "Requires independent NAS observation",
            ),
            ("IPv4 endpoint traffic", "Requires independent IPv4 probes"),
            ("IPv6 endpoint traffic", "Requires independent IPv6 probes"),
        ]
        .into_iter()
        .map(|(label, detail)| {
            vec![
                locale.text(label).to_owned(),
                locale.badge("Unknown", Tone::Warn),
                locale.text(detail).to_owned(),
            ]
        }),
        "",
    );
    let live = panel(
        locale,
        "Live enforcement evidence",
        "Use the trusted NAS management path and endpoint probes to verify the outcome.",
        &live_status,
    );
    let can_audit = context.allows(OperatorCapability::Audit);
    let commit_fields: &[&str] = if can_audit {
        &["Device", "Status", "Reason", "Operator", "Committed (UTC)"]
    } else {
        &["Device", "Status", "Committed (UTC)"]
    };
    let devices = table(
        locale,
        commit_fields,
        evidence.devices.iter().map(|entry| {
            let mut row = vec![
                link(
                    &context.drill_to(
                        Page::Enforcement,
                        Page::Enforcement,
                        ("device", &entry.target_id),
                    ),
                    &entry.target_id,
                    "rx-code",
                ),
                locale.badge("Committed", Tone::Good),
            ];
            if can_audit {
                row.extend([
                    revocation_reason(locale, &entry.reason),
                    escape(&entry.actor),
                ]);
            }
            row.push(timestamp(locale, entry.created_at));
            row
        }),
        "No device disable transactions are recorded in this view.",
    );
    let certificate_fields: &[&str] = if can_audit {
        &[
            "Device",
            "Certificate",
            "Reason",
            "Revoked (UTC)",
            "Queued (UTC)",
            "Open bindings",
        ]
    } else {
        &[
            "Device",
            "Certificate",
            "Revoked (UTC)",
            "Queued (UTC)",
            "Open bindings",
        ]
    };
    let revocations = table(
        locale,
        certificate_fields,
        evidence.revocations.iter().map(|entry| {
            let mut row = vec![
                link(
                    &context.drill_to(
                        Page::Enforcement,
                        Page::Enforcement,
                        ("device", &entry.device_id),
                    ),
                    &entry.device_id,
                    "rx-code",
                ),
                code(&entry.certificate_id),
            ];
            if can_audit {
                row.push(revocation_reason(locale, &entry.reason));
            }
            row.extend([
                timestamp(locale, entry.revoked_at),
                entry.queued_at.map_or_else(
                    || locale.text("No retained record").to_owned(),
                    |seconds| timestamp(locale, seconds),
                ),
                entry.open_bindings.to_string(),
            ]);
            row
        }),
        "No certificate revocations are recorded in this view.",
    );
    let devices = panel(
        locale,
        "Local revocation commits",
        "Persisted device disable events.",
        &devices,
    );
    let revocations = panel(
        locale,
        "Certificate revocations",
        "Stored revocations and local queue records.",
        &format!("{revocations}{}", context.pager()),
    );
    format!("{case}{devices}{live}{revocations}")
}

fn device_lookup(
    context: &Context<'_>,
    page: Page,
    device: &str,
    submit: &str,
    optional: bool,
) -> String {
    let locale = context.preferences.locale;
    let required = if optional { "" } else { " required" };
    let clear = if optional && !device.is_empty() {
        link(page.path(), locale.text("Show all"), "rx-button rx-quiet")
    } else {
        String::new()
    };
    format!(
        r#"<form class="rx-actions" method="get" action="{}">{limit}
        <label class="rx-field"><span>{device_label}</span><input class="rx-input" name="device" value="{}" spellcheck="false"{required}></label>
        <button class="rx-button" type="submit">{}</button>{clear}</form>"#,
        page.path(),
        escape(device),
        escape(locale.text(submit)),
        device_label = locale.text("Device ID"),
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
                ("Device ID", code(&device)),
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
                facts(locale, &details),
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
        Review::Invitation {
            device,
            csr_sha256,
            ttl_secs,
            renewal,
        } => (
            Page::Credentials,
            if renewal {
                "Review renewal invitation"
            } else {
                "Review enrollment invitation"
            },
            facts(
                locale,
                &[
                    ("Device ID", code(&device)),
                    ("Verified signing request digest", code(&csr_sha256)),
                    ("Lifetime (seconds)", ttl_secs.to_string()),
                ],
            ),
            if renewal {
                "The device must present its current valid credential and the exact reviewed signing request."
            } else {
                "Only the exact reviewed signing request can redeem the invitation."
            },
            "Issue invitation",
            false,
            device,
        ),
        Review::Revocation { device, reason } => (
            Page::Enforcement,
            "Review local revocation",
            facts(
                locale,
                &[
                    ("Device ID", code(&device)),
                    (
                        "Reason",
                        locale
                            .text(match reason {
                                RevocationReason::Lost => "Lost",
                                RevocationReason::Compromised => "Compromised",
                                RevocationReason::Retired => "Retired",
                            })
                            .to_owned(),
                    ),
                ],
            ),
            "Revocation is permanent. The transaction denies future authentication. NAS removal and endpoint traffic require separate evidence.",
            "Revoke device",
            true,
            device,
        ),
    };
    let fallback = url(page, &[("device", &device)]);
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
    context: &Context<'_>,
) -> String {
    let locale = context.preferences.locale;
    let status = facts(
        locale,
        &[
            ("Device ID", code(device)),
            ("Lifetime (seconds)", ttl_secs.to_string()),
        ],
    );
    let close = context.back_to(
        Page::Credentials,
        &url(Page::Credentials, &[("device", device)]),
    );
    panel(
        locale,
        "Invitation issued",
        "Copy the token now and deliver it privately to the intended device. It is displayed in this response only.",
        &format!(
            r#"<div class="rx-stack">{status}<label class="rx-field"><span>{token_label}</span>
            <textarea class="rx-input rx-code" rows="2" readonly spellcheck="false" autocomplete="off">{}</textarea></label>
            <div class="rx-actions">{close}</div></div>"#,
            escape(token),
            token_label = locale.text("Invitation token"),
        ),
    )
}

fn revocation_reason(locale: Locale, value: &str) -> String {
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
