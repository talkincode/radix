use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) fn credentials(data: &ConsoleEnrollment, context: &Context<'_>) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_secs()).ok());
    let certificates = table(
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
                badge("Revoked", Tone::Bad)
            } else if now.is_some_and(|now| certificate.not_after <= now) {
                badge("Expired", Tone::Bad)
            } else if now.is_some_and(|now| certificate.not_before > now) {
                badge("Not yet valid", Tone::Warn)
            } else if now.is_some_and(|now| certificate.not_after - now <= 7 * 86_400) {
                badge("Expiring soon", Tone::Warn)
            } else {
                badge("Stored", Tone::Neutral)
            };
            vec![
                link(
                    &url(Page::Devices, &[("device", &certificate.device_id)]),
                    &certificate.device_id,
                    "rx-code",
                ),
                code(&certificate.id),
                code(&certificate.issuer_id),
                timestamp(certificate.not_before),
                timestamp(certificate.not_after),
                state,
            ]
        }),
        "No certificates match this view.",
    );
    let invitations = table(
        &[
            "Device",
            "Purpose",
            "Created (UTC)",
            "Expires (UTC)",
            "Status",
        ],
        data.invitations.iter().map(|invitation| {
            let state = if invitation.issued_at.is_some() {
                badge("Redeemed", Tone::Good)
            } else if now.is_some_and(|now| invitation.expires_at <= now) {
                badge("Expired", Tone::Neutral)
            } else {
                badge("Pending", Tone::Info)
            };
            vec![
                link(
                    &url(Page::Devices, &[("device", &invitation.device_id)]),
                    &invitation.device_id,
                    "rx-code",
                ),
                if invitation.renewal {
                    "Renewal"
                } else {
                    "First enrollment"
                }
                .to_owned(),
                timestamp(invitation.created_at),
                timestamp(invitation.expires_at),
                state,
            ]
        }),
        "No invitations match this view.",
    );
    let device = context.filters.device.unwrap_or("");
    let filter = device_lookup(Page::Credentials, device, "Show credentials", true);
    let cert_panel = panel(
        "Device certificates",
        &format!(
            "Showing up to {} records. Current issuer trust and endpoint admission are evaluated independently.",
            context.result_limit()
        ),
        &format!("<div class=\"rx-stack\">{filter}{certificates}</div>"),
    );

    let form = if context.admin() && context.configured_enrollment {
        format!(
            r#"<form class="rx-stack" method="post" action="/console/credentials/review">{}
            <label class="rx-field"><span>Device ID</span><input class="rx-input" name="device" value="{}" spellcheck="false" required></label>
            <label class="rx-field"><span>Verified signing request digest (SHA-256)</span><input class="rx-input rx-code" name="csr_sha256" minlength="64" maxlength="64" pattern="[0-9a-fA-F]{{64}}" spellcheck="false" autocomplete="off" required></label>
            <label class="rx-field"><span>Lifetime (seconds)</span><input class="rx-input" type="number" name="ttl_secs" min="1" max="3600" value="600" required></label>
            <div class="rx-actions"><button class="rx-button rx-primary" type="submit">Review invitation</button></div></form>"#,
            context.csrf(),
            escape(device)
        )
    } else if context.configured_enrollment {
        String::from("<p>Administrators can issue invitations.</p>")
    } else {
        String::from("<p>The enrollment listener is disabled.</p>")
    };
    let prepare = panel(
        "Prepare an invitation",
        "Verify the owner, exact device ID and signing request digest through a trusted channel.",
        &form,
    );
    let rotation = panel(
        "Issuer lifecycle",
        "Manage trust files and restart on the administrative host.",
        r#"<ol class="rx-list"><li>Add the replacement issuer and verify clients during trust overlap.</li>
        <li>Switch the enrollment signer, then renew and test one device.</li>
        <li>Retire the old trust after migration. Recovery preserves existing revocations.</li></ol>"#,
    );
    let invite_panel = panel(
        "Enrollment invitations",
        &format!("Showing up to {} records.", context.result_limit()),
        &invitations,
    );
    if context.admin() && context.configured_enrollment {
        format!("<div class=\"rx-grid\">{prepare}{rotation}</div>{cert_panel}{invite_panel}")
    } else {
        format!("{cert_panel}{invite_panel}<div class=\"rx-grid\">{prepare}{rotation}</div>")
    }
}

pub(super) fn policies(policy: Option<&ConsolePolicy>, context: &Context<'_>) -> String {
    let device = context.filters.device.unwrap_or("");
    let read = device_lookup(Page::Policies, device, "Read policy", false);
    let Some(policy) = policy else {
        return panel(
            "Current policy",
            "Enter the exact, case-sensitive device ID from trusted provisioning records.",
            &read,
        );
    };

    let current = policy.current;
    let details = facts(&[
        ("Device ID", code(device)),
        ("Configured VLAN", current.vlan.to_string()),
        ("Revision", current.version.to_string()),
    ]);
    let change_form = if context.admin() {
        let expected = hidden("expected_version", &current.version.to_string());
        let target = hidden("device", device);
        format!(
            r#"<form class="rx-actions" method="post" action="/console/policies/review">{}{target}{expected}
            <label class="rx-field"><span>New VLAN</span><input class="rx-input" type="number" min="1" max="4094" name="vlan" inputmode="numeric" required></label>
            <button class="rx-button rx-primary" type="submit">Review change</button></form>"#,
            context.csrf(),
        )
    } else {
        String::from(
            "<p class=\"rx-muted\">Administrator access is required to change or roll back the policy.</p>",
        )
    };
    let current_panel = panel(
        "Current policy",
        "This VLAN is evaluated at full authentication. Existing sessions can retain their granted VLAN.",
        &format!("<div class=\"rx-stack\">{read}{details}{change_form}</div>"),
    );
    let history = table(
        &["Revision", "VLAN", "Action"],
        policy.history.iter().map(|revision| {
            let action = if revision.version == current.version {
                badge("Current", Tone::Info)
            } else if revision.version < current.version && context.admin() {
                let expected = hidden("expected_version", &current.version.to_string());
                let restore = hidden("restore_version", &revision.version.to_string());
                let target = hidden("device", device);
                format!(
                    r#"<form method="post" action="/console/policies/review">{}{target}{expected}{restore}
                    <button class="rx-button rx-quiet" type="submit" aria-label="Review rollback to revision {}">Review rollback</button></form>"#,
                    context.csrf(), revision.version,
                )
            } else {
                String::from("—")
            };
            vec![revision.version.to_string(), revision.vlan.to_string(), action]
        }),
        "No prior policy revisions are recorded.",
    );
    let history = panel(
        "Revision history",
        "A rollback records the restored VLAN under a new revision.",
        &history,
    );
    format!("{current_panel}{history}")
}

pub(super) fn enforcement(
    evidence: &ConsoleEnforcement,
    device: Option<&ConsoleDevice>,
    context: &Context<'_>,
) -> String {
    let target = context.filters.device.unwrap_or("");
    let summary = device.map_or_else(String::new, |device| {
        facts(&[
            ("Device ID", code(&device.id)),
            (
                "Local device status",
                if device.active {
                    badge("Active", Tone::Neutral)
                } else {
                    badge("Disabled", Tone::Bad)
                },
            ),
            (
                "Revoked certificates",
                device.revoked_credentials.to_string(),
            ),
            ("Open accounting bindings", device.open_bindings.to_string()),
        ])
    });
    let lookup = device_lookup(Page::Enforcement, target, "Show evidence", true);
    let review = if context.admin() {
        let reason = select(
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
            <label class="rx-field"><span>Exact device ID</span><input class="rx-input" name="device" value="{}" spellcheck="false" required></label>{reason}
            <button class="rx-button rx-danger" type="submit">Review revocation</button></form>"#,
            context.csrf(),
            escape(target),
        )
    } else {
        String::new()
    };
    let case = panel(
        "Device case",
        "Revocation durably denies new authentication for the exact device.",
        &format!("<div class=\"rx-stack\">{lookup}{summary}{review}</div>"),
    );
    let live_status = table(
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
                label.to_owned(),
                badge("Unknown", Tone::Warn),
                detail.to_owned(),
            ]
        }),
        "",
    );
    let live = panel(
        "Live enforcement evidence",
        "Use the trusted NAS management path and endpoint probes to verify the outcome.",
        &live_status,
    );
    let devices = table(
        &["Device", "Status", "Reason", "Operator", "Committed (UTC)"],
        evidence.devices.iter().map(|entry| {
            vec![
                link(
                    &url(Page::Enforcement, &[("device", &entry.target_id)]),
                    &entry.target_id,
                    "rx-code",
                ),
                badge("Committed", Tone::Good),
                escape(&entry.reason),
                escape(&entry.actor),
                timestamp(entry.created_at),
            ]
        }),
        "No device disable transactions are recorded in this view.",
    );
    let revocations = table(
        &[
            "Device",
            "Certificate",
            "Reason",
            "Revoked (UTC)",
            "Queued (UTC)",
            "Open bindings",
        ],
        evidence.revocations.iter().map(|entry| {
            vec![
                link(
                    &url(Page::Enforcement, &[("device", &entry.device_id)]),
                    &entry.device_id,
                    "rx-code",
                ),
                code(&entry.certificate_id),
                escape(&entry.reason),
                timestamp(entry.revoked_at),
                entry
                    .queued_at
                    .map_or_else(|| String::from("No retained record"), timestamp),
                entry.open_bindings.to_string(),
            ]
        }),
        "No certificate revocations are recorded in this view.",
    );
    let devices = panel(
        "Local revocation commits",
        "Persisted device disable events.",
        &devices,
    );
    let revocations = panel(
        "Certificate revocations",
        "Stored revocations and local queue records.",
        &revocations,
    );
    format!("{case}{devices}{live}{revocations}")
}

fn device_lookup(page: Page, device: &str, submit: &str, optional: bool) -> String {
    let required = if optional { "" } else { " required" };
    let clear = if optional && !device.is_empty() {
        link(page.path(), "Show all", "rx-button rx-quiet")
    } else {
        String::new()
    };
    format!(
        r#"<form class="rx-actions" method="get" action="{}">
        <label class="rx-field"><span>Device ID</span><input class="rx-input" name="device" value="{}" spellcheck="false"{required}></label>
        <button class="rx-button" type="submit">{}</button>{clear}</form>"#,
        page.path(),
        escape(device),
        escape(submit)
    )
}

pub(super) fn review(review: Review, confirmation: &str, context: &Context<'_>) -> String {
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
                facts(&details),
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
            facts(&[
                ("Device ID", code(&device)),
                ("Verified signing request digest", code(&csr_sha256)),
                ("Lifetime (seconds)", ttl_secs.to_string()),
            ]),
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
            facts(&[
                ("Device ID", code(&device)),
                (
                    "Reason",
                    match reason {
                        RevocationReason::Lost => "Lost",
                        RevocationReason::Compromised => "Compromised",
                        RevocationReason::Retired => "Retired",
                    }
                    .to_owned(),
                ),
            ]),
            "Revocation is permanent. The transaction denies future authentication. NAS removal and endpoint traffic require separate evidence.",
            "Revoke device",
            true,
            device,
        ),
    };
    let cancel = link(&url(page, &[("device", &device)]), "Cancel", "rx-button");
    let tone = if danger { "rx-danger" } else { "rx-primary" };
    let reviewed = hidden("confirmation", confirmation);
    panel(
        title,
        "",
        &format!(
            r#"<div class="rx-stack">{readback}<p class="rx-notice">{effect}</p>
            <form class="rx-actions" method="post" action="{}/apply" data-console-submit-once>{}{reviewed}
            {cancel}<button class="rx-button {tone}" type="submit">{submit}</button></form></div>"#,
            page.path(),
            context.csrf()
        ),
    )
}

pub(super) fn invitation(device: &str, token: &str, ttl_secs: u64) -> String {
    let status = facts(&[
        ("Device ID", code(device)),
        ("Lifetime (seconds)", ttl_secs.to_string()),
    ]);
    let close = link(
        &url(Page::Credentials, &[("device", device)]),
        "Back to credentials",
        "rx-button",
    );
    panel(
        "Invitation issued",
        "Copy the token now and deliver it privately to the intended device. It is displayed in this response only.",
        &format!(
            r#"<div class="rx-stack">{status}<label class="rx-field"><span>Invitation token</span>
            <textarea class="rx-input rx-code" rows="2" readonly spellcheck="false" autocomplete="off">{}</textarea></label>
            <div class="rx-actions">{close}</div></div>"#,
            escape(token)
        ),
    )
}
