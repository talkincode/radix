use super::*;
use radix_store::{ConsoleAccessEvent, ConsoleAccessSummary, ConsoleDecision};

pub(in crate::console::pages) fn overview(
    overview: ConsoleOverview,
    summary: Option<&ConsoleAccessSummary>,
    context: &Context<'_>,
) -> String {
    let locale = context.preferences.locale;
    let can_diagnose = context.allows(OperatorCapability::Diagnostics);
    let search = if can_diagnose {
        let summary = summary.map_or_else(String::new, |summary| summary_strip(summary, locale));
        let action = link(
            Page::Diagnostics.path(),
            words(locale, "Troubleshoot access", "排查接入故障"),
            "rx-button rx-primary",
        );
        format!(
            r#"<section class="rx-panel rx-access-start">
                <div>
                    <h2>{}</h2>
                    <p>{}</p>
                </div>
                <div class="rx-access-start-action">{action}</div>
                {summary}
            </section>"#,
            words(
                locale,
                "Network access in the past hour",
                "过去 1 小时接入情况"
            ),
            words(
                locale,
                "Start with the time and switch. The employee does not need an IP address.",
                "知道故障时间和接入交换机，就可以开始排查。",
            ),
        )
    } else {
        String::new()
    };

    let recent = record_list(
        overview.decisions.iter().take(8).map(AccessRow::from),
        |id| {
            can_diagnose.then(|| {
                url(
                    Page::Diagnostics,
                    &[("event", &id.to_string()), ("back", Page::Overview.path())],
                )
            })
        },
        can_diagnose.then_some(Page::Overview.path()),
        locale,
        words(
            locale,
            "No access records have been received yet.",
            "还没有接入记录。",
        ),
    );
    let recent = panel(locale, "Recent access records", "", &recent);

    let metrics = [
        (Page::Devices, "Registered devices", "已登记设备", overview.device_count),
        (Page::Sessions, "Sessions without an end record", "未结束的会话记录", overview.open_bindings),
        (Page::Network, "Network access equipment", "接入设备", overview.nas_count),
        (Page::Enforcement, "Queued revocations", "待处理撤销", overview.queued_revocations),
    ]
    .into_iter()
    .map(|(page, en, zh, number)| {
        format!(
            r#"<a class="rx-panel rx-metric" href="{}"><span>{}</span><strong>{number}</strong></a>"#,
            page.path(),
            words(locale, en, zh),
        )
    })
    .collect::<String>();

    let activity = if context.allows(OperatorCapability::Audit) {
        let activity = audit_table(overview.audit.iter().take(5), false, locale);
        let open_audit = link(Page::Audit.path(), locale.text("Open audit"), "rx-button");
        panel(
            locale,
            "Recent operator activity",
            "",
            &format!(
                r#"<div class="rx-stack">{activity}<div class="rx-actions">{open_audit}</div></div>"#
            ),
        )
    } else {
        String::new()
    };
    format!(r#"{search}{recent}<div class="rx-metrics">{metrics}</div>{activity}"#)
}

pub(in crate::console::pages) fn access_records(
    records: &[ConsoleAccessEvent],
    selected: Option<&ConsoleAccessEvent>,
    switches: &[String],
    summary: &ConsoleAccessSummary,
    context: &Context<'_>,
) -> String {
    let locale = context.preferences.locale;
    let filters = Filters {
        event: None,
        ..context.filters
    };
    let list_href = filters.href(Page::Diagnostics, &[]);
    if let Some(event) = selected {
        let selected_href = context.filters.href(Page::Diagnostics, &[]);
        let back = context.back.map_or_else(
            || back_link(Page::Diagnostics, &list_href, locale),
            |_| String::new(),
        );
        return format!("{back}{}", detail(event, &selected_href, locale));
    }
    let search = filter_form(switches, context);
    let rows = record_list(
        records.iter().map(AccessRow::from),
        |id| {
            Some(filters.href(
                Page::Diagnostics,
                &[("event", &id.to_string()), ("back", &list_href)],
            ))
        },
        Some(&list_href),
        locale,
        words(
            locale,
            "No matching records. Try a wider time range or check the switch name.",
            "没有匹配的接入记录。可以扩大时间范围，或核对交换机名称。",
        ),
    );
    let results = panel(
        locale,
        "Access records",
        "",
        &format!(
            r#"<div class="rx-stack">{}{rows}{}</div>"#,
            summary_strip(summary, locale),
            context.pager(),
        ),
    );
    let by_ip = super::ip_search_form("", context);
    format!(
        r#"{search}<div id="access-results" tabindex="-1">{results}</div>
        <details class="rx-panel rx-access-ip">
            <summary>{}</summary>
            {by_ip}
        </details>"#,
        words(
            locale,
            "Search historical records by IP address",
            "按 IP 地址查历史记录"
        ),
    )
}

fn filter_form(switches: &[String], context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
    let picked = context.filters.nas.unwrap_or_default();
    let mut options = String::new();
    for switch in switches {
        let _ = write!(options, r#"<option value="{}"></option>"#, escape(switch),);
    }
    let time = context.filters.range.unwrap_or_else(|| {
        if context.filters.from.is_some() && context.filters.to.is_some() {
            "custom"
        } else {
            "1h"
        }
    });
    let range = select(
        locale,
        "range",
        "Time range",
        time,
        &[
            ("15m", "Last 15 minutes"),
            ("1h", "Last hour"),
            ("24h", "Last 24 hours"),
            ("custom", "Custom time range"),
        ],
    );
    let status = select(
        locale,
        "status",
        "Access result",
        context.filters.status.unwrap_or_default(),
        &[("", "All results"), ("denied", "Only denied")],
    );
    let from = escape(context.filters.from.unwrap_or_default());
    let to = escape(context.filters.to.unwrap_or_default());
    let save_limit = context.limit_field();
    let html = format!(
        r#"<form class="rx-access-filters" action="/console/diagnostics#access-results" method="get" data-access-filters
            data-access-invalid-time="{invalid}" data-access-ambiguous-time="{ambiguous}">
            {save_limit}
            {range}
            <label class="rx-field">
                <span>{switch}</span>
                <input class="rx-input" name="nas" type="search" list="access-switches"
                    value="{picked}" placeholder="{any_switch}" maxlength="256" spellcheck="false">
                <datalist id="access-switches">{options}</datalist>
            </label>
            {status}
            <div class="rx-access-custom-time" data-access-custom>
                <label class="rx-field">
                    <span>{from_label} <span data-access-utc>(UTC)</span></span>
                    <input class="rx-input" name="from" type="datetime-local" value="{from}">
                </label>
                <label class="rx-field">
                    <span>{to_label} <span data-access-utc>(UTC)</span></span>
                    <input class="rx-input" name="to" type="datetime-local" value="{to}">
                </label>
                <label class="rx-field" data-access-zone-field hidden>
                    <span>{zone_label}</span>
                    <select class="rx-select" data-access-zone>
                        <option value="local">{local}</option>
                        <option value="utc">UTC</option>
                    </select>
                </label>
                <noscript><p class="rx-muted">{no_script}</p></noscript>
            </div>
            <button class="rx-button rx-primary" type="submit">{search}</button>
        </form>"#,
        switch = words(locale, "Switch or access point", "交换机或接入点"),
        picked = escape(picked),
        any_switch = words(locale, "All switches", "所有接入点"),
        from_label = words(locale, "From", "开始"),
        to_label = words(locale, "Through", "结束（含）"),
        zone_label = words(locale, "Time zone", "时区"),
        local = words(locale, "This device", "本机时间"),
        no_script = words(
            locale,
            "Enter UTC times for a custom range.",
            "自定义时间范围使用 UTC。"
        ),
        invalid = escape(words(
            locale,
            "This local time does not occur. Check the time or use UTC.",
            "这个本机时间不存在。请核对时间或改用 UTC。"
        )),
        ambiguous = escape(words(
            locale,
            "This local time occurs twice. Use UTC to select the exact time.",
            "这个本机时间对应两个时刻。请改用 UTC 指定确切时间。"
        )),
        search = words(locale, "Find access records", "查找接入记录"),
    );
    panel(locale, "Find a request", "", &html)
}

fn summary_strip(summary: &ConsoleAccessSummary, locale: Locale) -> String {
    let accepted = match locale {
        Locale::En => format!("{} allowed", summary.accepted),
        Locale::Zh => format!("{} 条允许接入", summary.accepted),
    };
    let denied = match locale {
        Locale::En => format!("{} denied", summary.rejected),
        Locale::Zh => format!("{} 条拒绝", summary.rejected),
    };
    let latest = summary.last_at.map_or_else(String::new, |time| {
        format!(
            r#"<span class="rx-access-latest"><span>{}</span>{}</span>"#,
            words(locale, "Latest", "最近一条"),
            record_time(time, locale),
        )
    });
    let accepted_tone = if summary.accepted > 0 {
        Tone::Good
    } else {
        Tone::Neutral
    };
    let denied_tone = if summary.rejected > 0 {
        Tone::Bad
    } else {
        Tone::Neutral
    };
    format!(
        r#"<div class="rx-access-summary">{}{denied}{latest}</div>"#,
        super::super::super::ui::badge(&accepted, accepted_tone),
        denied = super::super::super::ui::badge(&denied, denied_tone),
    )
}

#[derive(Clone, Copy)]
struct AccessRow<'a> {
    trace_id: i64,
    created_at: i64,
    nas_id: &'a str,
    decision: &'a str,
    device_id: Option<&'a str>,
    device_name: Option<&'a str>,
    device_type: Option<&'a str>,
}

impl<'a> From<&'a ConsoleDecision> for AccessRow<'a> {
    fn from(row: &'a ConsoleDecision) -> Self {
        Self {
            trace_id: row.trace_id,
            created_at: row.created_at,
            nas_id: &row.nas_id,
            decision: &row.decision,
            device_id: row.device_id.as_deref(),
            device_name: row.device_name.as_deref(),
            device_type: row.device_type.as_deref(),
        }
    }
}

impl<'a> From<&'a ConsoleAccessEvent> for AccessRow<'a> {
    fn from(event: &'a ConsoleAccessEvent) -> Self {
        Self {
            trace_id: event.trace_id,
            created_at: event.created_at,
            nas_id: &event.nas_id,
            decision: &event.decision,
            device_id: event.device_id.as_deref(),
            device_name: event.device_name.as_deref(),
            device_type: event.device_type.as_deref(),
        }
    }
}

fn record_list<'a>(
    rows: impl IntoIterator<Item = AccessRow<'a>>,
    event_href: impl Fn(i64) -> Option<String>,
    back: Option<&str>,
    locale: Locale,
    empty: &str,
) -> String {
    let mut rows = rows.into_iter().peekable();
    if rows.peek().is_none() {
        return format!(r#"<p class="rx-empty">{}</p>"#, escape(empty));
    }
    let mut html = String::from(r#"<ul class="rx-access-list">"#);
    for row in rows {
        let status = result_badge(row.decision, locale);
        let reason = if row.decision == "accept" {
            String::new()
        } else {
            format!(
                r#"<span class="rx-access-reason">{}</span>"#,
                reason_text(row.decision, locale),
            )
        };
        let view = event_href(row.trace_id).map_or_else(String::new, |href| {
            let label = words(locale, "View record", "查看记录");
            format!(
                r#"<a class="rx-button" href="{}" data-access-event="{}">{}<span class="rx-sr-only"> #{}</span></a>"#,
                escape(&href),
                row.trace_id,
                label,
                row.trace_id,
            )
        });
        let _ = write!(
            html,
            r#"<li class="rx-access-row">
                <div class="rx-access-outcome">
                    <div class="rx-access-result">{status}{reason}</div>
                    {}
                </div>
                <div class="rx-access-target">
                    <span class="rx-access-switch">{} <strong>{}</strong></span>
                    {}
                </div>
                <div class="rx-access-open">{view}</div>
            </li>"#,
            record_time(row.created_at, locale),
            words(locale, "Via", "接入点"),
            escape(row.nas_id),
            back.map_or_else(String::new, |back| device_link(row, back, locale)),
        );
    }
    html.push_str("</ul>");
    html
}

fn detail(event: &ConsoleAccessEvent, back: &str, locale: Locale) -> String {
    let row = AccessRow::from(event);
    let summary = facts(
        locale,
        &[
            ("Access result", result_badge(row.decision, locale)),
            ("Time", record_time(row.created_at, locale)),
            ("Switch or access point", escape(row.nas_id)),
            ("Device", device_link(row, back, locale)),
            (
                "Granted VLAN",
                event
                    .granted_vlan
                    .map_or_else(|| "—".to_owned(), |vlan| format!("VLAN {vlan}")),
            ),
            ("Session record", session_status(event, locale).to_owned()),
        ],
    );
    let technical = facts(
        locale,
        &[
            ("Record number", code(&format!("#{}", row.trace_id))),
            ("Decision code", code(row.decision)),
            (
                "Admission transport",
                format!(
                    "{} · {}",
                    transport(&event.transport),
                    family(locale, event.family)
                ),
            ),
        ],
    );
    let technical_label = words(locale, "Technical details", "技术详情");
    let next_label = words(locale, "What to check next", "下一步查哪里");
    let title = reason_text(row.decision, locale);
    let next = next_step(row.decision, locale);
    let nearby = utc_minute(row.created_at.saturating_sub(600).max(0))
        .zip(utc_minute(row.created_at.saturating_add(600)))
        .map_or_else(String::new, |(from, to)| {
            let href = url(
                Page::Diagnostics,
                &[
                    ("range", "custom"),
                    ("from", &from),
                    ("to", &to),
                    ("nas", row.nas_id),
                ],
            );
            link(
                &href,
                words(
                    locale,
                    "See nearby requests on this switch",
                    "查这个接入点前后的记录",
                ),
                "rx-button",
            )
        });
    format!(
        r#"<section class="rx-panel rx-stack rx-access-detail" id="access-event-detail">
            <h2>{title}</h2>
            {summary}
            <div class="rx-access-next"><h3>{next_label}</h3><p>{next}</p></div>
            <div class="rx-actions">{nearby}</div>
            <details class="rx-access-technical"><summary>{technical_label}</summary>{technical}</details>
        </section>"#,
    )
}

fn device_link(row: AccessRow<'_>, back: &str, locale: Locale) -> String {
    let Some(id) = row.device_id else {
        return format!(
            r#"<span class="rx-muted">{}</span>"#,
            words(locale, "Device not confirmed", "设备未确认"),
        );
    };
    let href = url(Page::Devices, &[("device", id), ("back", back)]);
    let name = escape(
        row.device_name
            .unwrap_or_else(|| locale.text("Unnamed device")),
    );
    let identifier = row.device_name.map_or_else(
        || format!(r#"<span class="rx-muted"> · {}</span>"#, escape(id)),
        |_| String::new(),
    );
    let kind = row.device_type.map_or_else(String::new, |kind| {
        format!(r#"<span class="rx-muted"> · {}</span>"#, escape(kind))
    });
    format!(
        r#"<span class="rx-access-device"><a href="{}" data-access-device>{name}</a>{identifier}{kind}</span>"#,
        escape(&href),
    )
}

fn result_badge(decision: &str, locale: Locale) -> String {
    if decision == "accept" {
        super::super::super::ui::badge(words(locale, "Allowed", "允许接入"), Tone::Good)
    } else {
        super::super::super::ui::badge(words(locale, "Denied", "拒绝"), Tone::Bad)
    }
}

fn session_status(event: &ConsoleAccessEvent, locale: Locale) -> &'static str {
    match &event.session {
        Some(session) if session.closed_at.is_some() => {
            words(locale, "Session end recorded", "已收到会话结束记录")
        }
        Some(_) => words(locale, "Session start recorded", "已收到会话开始记录"),
        None => words(
            locale,
            "No session record for this request",
            "这次请求没有会话记录",
        ),
    }
}

fn reason_text(decision: &str, locale: Locale) -> &'static str {
    let (en, zh) = match decision {
        "accept" => ("Access allowed", "已允许接入"),
        "reject_revoked" => ("Device certificate was revoked", "设备证书已撤销"),
        "reject_expired" => ("Device certificate has expired", "设备证书已过期"),
        "reject_not_yet_valid" => ("Device certificate is not valid yet", "设备证书尚未生效"),
        "reject_missing_certificate" => ("Device did not send a certificate", "设备未提交证书"),
        "reject_unregistered" => ("Device certificate is not registered", "设备证书未登记"),
        "reject_disabled" => ("Device or account is disabled", "设备或账户已停用"),
        "reject_no_policy" => (
            "No access policy matches this device",
            "设备没有匹配的接入策略",
        ),
        "reject_policy_changed" => (
            "Access policy changed during authentication",
            "认证期间接入策略发生变化",
        ),
        "reject_invalid_certificate" | "reject_invalid_purpose" | "reject_invalid_serial" => {
            ("Device certificate is invalid", "设备证书无效")
        }
        "reject_untrusted" => ("Certificate issuer is not trusted", "证书签发机构不受信任"),
        "reject_mismatched" | "reject_identity" => {
            ("Device identity did not match", "设备身份校验不通过")
        }
        "reject_tls_failed" | "reject_tls_incompatible" => {
            ("Secure connection failed", "安全连接未建立")
        }
        "reject_method" | "reject_unsupported" => {
            ("Authentication method is unsupported", "认证方式不受支持")
        }
        "reject_capacity" => ("Authentication service was busy", "认证服务当时繁忙"),
        _ => ("Authentication was denied", "认证未通过"),
    };
    words(locale, en, zh)
}

fn next_step(decision: &str, locale: Locale) -> &'static str {
    let (en, zh) = match decision {
        "accept" => (
            "If the employee still has no IP address, check the switch port's assigned VLAN and whether DHCP is available there.",
            "如果员工仍未拿到 IP，请检查交换机端口当前所在的 VLAN，以及该 VLAN 的 DHCP 服务。",
        ),
        "reject_revoked" => (
            "Check why this certificate was revoked and confirm which device the employee is using. For an approved device, use the enrollment process to renew access.",
            "先核对证书撤销原因和员工实际使用的设备。确认设备可以接入后，通过登记流程重新发放证书。",
        ),
        "reject_expired" | "reject_not_yet_valid" => (
            "Check the device clock and the certificate validity dates. Request a renewal if the certificate has expired.",
            "检查终端时间和证书有效期。证书过期时，请办理续期。",
        ),
        "reject_missing_certificate" | "reject_unregistered" => (
            "Check which certificate the device has installed and whether it completed enrollment.",
            "检查终端安装了哪张证书，以及是否完成设备登记。",
        ),
        "reject_disabled" | "reject_no_policy" | "reject_policy_changed" => (
            "Check the device registration and its assigned access policy. After confirming configuration, have the employee reconnect.",
            "核对设备登记状态和接入策略。确认配置后，让员工重新连接。",
        ),
        "reject_invalid_certificate"
        | "reject_invalid_purpose"
        | "reject_invalid_serial"
        | "reject_untrusted"
        | "reject_mismatched"
        | "reject_identity" => (
            "Check the certificate selected on the device, its issuer, and the registration used for the device.",
            "检查终端选择的证书、签发机构和设备登记信息。",
        ),
        _ => (
            "Check whether other devices on this switch failed at the same time. Compare the switch port and authentication settings before asking the employee to reconnect.",
            "先查同一接入点附近时段是否还有其他失败，再核对交换机端口和认证配置。",
        ),
    };
    words(locale, en, zh)
}

fn words<'a>(locale: Locale, en: &'a str, zh: &'a str) -> &'a str {
    match locale {
        Locale::En => en,
        Locale::Zh => zh,
    }
}
