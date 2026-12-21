//! Present the same local checks on every device surface. A live connection
//! cannot be inferred from a grant, a session without a Stop or an address.
use super::*;
use radix_store::{ConsoleCertificateState, ConsoleReadiness::*};

struct Guidance {
    key: &'static str,
    tone: Tone,
    reason: &'static str,
    next: &'static str,
}

fn guidance(device: &ConsoleDevice) -> Guidance {
    let (key, tone, reason, next) = match device.readiness {
        Disabled => (
            "disabled",
            Tone::Neutral,
            "Disabled",
            match device.disabled_reason.as_deref() {
                Some("retired") if device.open_bindings == 0 => {
                    "This device was retired. Leave access disabled."
                }
                Some("retired") => {
                    "This device was retired. Check the switch for any remaining sessions."
                }
                Some("lost" | "compromised") => {
                    "Keep access disabled. Check for remaining sessions on the switch and confirm that traffic stopped."
                }
                _ => "Check the reason for disabling this device before considering any change.",
            },
        ),
        OwnerDisabled => (
            "owner",
            Tone::Neutral,
            "Owner disabled",
            "Check the owner's account with the administrator before restoring access.",
        ),
        NoPolicy => (
            "policy",
            Tone::Warn,
            "Missing access policy",
            "Ask an administrator to assign a VLAN policy, then check the device certificates.",
        ),
        NoCertificate => (
            "missing",
            Tone::Warn,
            "No certificate",
            "Verify the device and complete initial enrollment before connecting.",
        ),
        Revoked => (
            "revoked",
            Tone::Bad,
            "All certificates revoked",
            "Check the revocation reason. Have an administrator verify the device before reissuing a certificate.",
        ),
        Expired => (
            "expired",
            Tone::Bad,
            if device.expired_credentials == device.credential_count {
                "All certificates expired"
            } else {
                "No valid certificate"
            },
            "Expired certificates cannot be renewed. Ask an administrator to verify the device and reissue a certificate.",
        ),
        NotYetValid => (
            "pending",
            Tone::Warn,
            "Certificate not yet valid",
            "Check the device clock and retry after the certificate becomes valid.",
        ),
        Unpinned => (
            "unverified",
            Tone::Bad,
            "Missing certificate fingerprint",
            "Have an administrator verify the certificate and complete its registration.",
        ),
        Expiring => (
            "expiring",
            Tone::Warn,
            "Certificates expiring",
            "Renew within seven days, before the last valid certificate expires.",
        ),
        Ready => (
            "ready",
            Tone::Good,
            "Local checks passed",
            "If access fails, check the certificate installed on the device and the latest switch records.",
        ),
    };
    Guidance {
        key,
        tone,
        reason,
        next,
    }
}

pub(super) fn certificate_badge(
    certificate: &radix_store::ConsoleCertificate,
    locale: Locale,
) -> String {
    use ConsoleCertificateState as State;
    let (label, tone) = match certificate.state {
        State::Revoked => ("Revoked", Tone::Bad),
        State::Expired => ("Expired", Tone::Bad),
        State::NotYetValid => ("Not yet valid", Tone::Warn),
        State::Unpinned => ("Missing certificate fingerprint", Tone::Bad),
        State::Expiring => ("Expiring soon", Tone::Warn),
        State::Valid => ("Valid", Tone::Good),
    };
    locale.badge(
        label,
        if certificate.access_disabled {
            Tone::Neutral
        } else {
            tone
        },
    )
}

pub(super) fn badge(device: &ConsoleDevice, locale: Locale) -> String {
    let g = guidance(device);
    format!(
        r#"<span data-device-state="{}">{}</span>"#,
        g.key,
        locale.badge(g.reason, g.tone)
    )
}

pub(super) fn next_step(device: &ConsoleDevice, locale: Locale) -> String {
    escape(locale.text(guidance(device).next))
}

pub(super) fn valid_count(device: &ConsoleDevice) -> String {
    format!(
        r#"<span data-valid-count>{} / {}</span>"#,
        device.usable_credentials, device.credential_count
    )
}

pub(super) fn enabled(active: bool, locale: Locale) -> String {
    if active {
        locale.badge("Enabled", Tone::Info)
    } else {
        locale.badge("Disabled", Tone::Neutral)
    }
}

fn condition(device: &ConsoleDevice, locale: Locale) -> String {
    let (label, tone) = match device.readiness {
        Disabled | OwnerDisabled => ("Blocked by configuration", Tone::Neutral),
        NoPolicy | NoCertificate | NotYetValid => ("Requirements not met", Tone::Warn),
        Unpinned | Revoked | Expired => ("Cannot authenticate", Tone::Bad),
        Expiring => ("Renew soon", Tone::Warn),
        Ready => ("Requirements met", Tone::Good),
    };
    locale.badge(label, tone)
}

fn relevant_date(device: &ConsoleDevice, locale: Locale) -> String {
    let (label, when) = match device.readiness {
        Disabled => ("Disabled on", device.disabled_at),
        Expired => ("Last expiry", device.last_expired_at),
        NotYetValid => ("Valid from", device.next_valid_at),
        Expiring | Ready => ("Last valid certificate expires", device.usable_until),
        _ => return String::new(),
    };
    when.map_or_else(String::new, |at| {
        format!(
            r#"<span class="rx-state-date">{} {}</span>"#,
            locale.text(label),
            record_time(at, locale)
        )
    })
}

pub(super) fn summary(device: &ConsoleDevice, locale: Locale) -> String {
    let g = guidance(device);
    let cells = [
        ("Device setting", enabled(device.active, locale)),
        ("New authentication", condition(device, locale)),
        ("Online now", locale.badge("Unconfirmed", Tone::Neutral)),
        ("Valid / total certificates", valid_count(device)),
    ]
    .into_iter()
    .map(|(label, value)| format!("<div><dt>{}</dt><dd>{value}</dd></div>", locale.text(label)))
    .collect::<String>();
    let headline = match device.readiness {
        Disabled | OwnerDisabled => "New access is disabled",
        Ready => "Local policy and credentials are in order",
        Expiring => "A certificate is due for renewal",
        _ => "New authentication is blocked",
    };
    format!(
        r#"<section class="rx-panel rx-current" data-current-device data-device-state="{}">
        <div class="rx-state-head"><h2>{} {}</h2><span class="rx-muted">{} {}</span></div>
        <p>{}</p><dl class="rx-state-grid">{cells}</dl>{}
        </section>"#,
        g.key,
        locale.badge(g.reason, g.tone),
        locale.text(headline),
        locale.text("Checked"),
        record_time(device.checked_at, locale),
        next_step(device, locale),
        relevant_date(device, locale)
    )
}

/// A scoped certificate, policy or session page may show old records as well.
pub(super) fn scoped(device: &ConsoleDevice, page: Page, context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
    let href = context.drill_to(page, Page::Devices, ("device", &device.id));
    format!(
        r#"<div class="rx-panel rx-state-strip"><div><strong>{}</strong> {} {} <span class="rx-muted">{} {}</span></div><p>{}</p></div>"#,
        locale.text("Current status"),
        link(&href, inventory::device_name(device, locale), ""),
        badge(device, locale),
        locale.text("Valid / total certificates"),
        valid_count(device),
        next_step(device, locale)
    )
}

pub(super) fn attention(overview: &ConsoleOverview, locale: Locale) -> String {
    let href = url(Page::Devices, &[("status", "attention")]);
    let rows = overview
        .attention_devices
        .iter()
        .map(|d| {
            let detail = url(
                Page::Devices,
                &[("device", &d.id), ("back", Page::Overview.path())],
            );
            let name = inventory::identity_link(
                &detail,
                inventory::device_name(d, locale),
                d.device_type.as_deref(),
                &d.id,
            );
            format!(
                r#"<li><div>{name}</div>{}<span class="rx-muted">{}</span></li>"#,
                badge(d, locale),
                next_step(d, locale)
            )
        })
        .collect::<String>();
    let content = if rows.is_empty() {
        format!(
            r#"<p class="rx-muted">{}</p>"#,
            locale.text("No enabled devices need attention.")
        )
    } else {
        format!(r#"<ul class="rx-worklist">{rows}</ul>"#)
    };
    format!(
        r#"<section class="rx-panel" data-device-attention>
        <div class="rx-panel-head"><h2>{} <span data-attention-count>{}</span></h2>{}</div>{content}</section>"#,
        locale.text("Devices needing attention"),
        overview.attention_count,
        link(&href, locale.text("View all"), "rx-access-more")
    )
}
