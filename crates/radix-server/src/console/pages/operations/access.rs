use super::*;
use crate::console::ui::badge;
use radix_store::{ConsoleAccessEvent, ConsoleAccessSummary};

pub(in crate::console::pages) fn overview(
    overview: ConsoleOverview,
    summary: Option<&ConsoleAccessSummary>,
    switches: &[String],
    context: &Context<'_>,
) -> String {
    let locale = context.preferences.locale;
    let can_diagnose = context.allows(OperatorCapability::Diagnostics);
    let search = if can_diagnose {
        let counts = summary.map_or_else(String::new, |summary| {
            format!(
                r#"<div class="rx-access-summary"><span>{}</span>{}</div>"#,
                locale.text("Last hour"),
                summary_strip(summary, locale),
            )
        });
        section(
            locale.text("Access diagnostics"),
            &counts,
            &filter_form(switches, context),
        )
    } else {
        String::new()
    };
    let more = if can_diagnose {
        // An idle switch may have no records in the default hour. Anchor
        // the link to the day ending at the newest displayed decision.
        let latest = overview.decisions.iter().map(|row| row.created_at).max();
        let listing = latest.and_then(|time| {
            let from = utc_minute(time.saturating_sub((24 * 60 - 1) * 60).max(0))?;
            let to = utc_minute(time)?;
            Some(url(
                Page::Diagnostics,
                &[("range", "custom"), ("from", &from), ("to", &to)],
            ))
        });
        link(
            listing
                .as_deref()
                .unwrap_or_else(|| Page::Diagnostics.path()),
            words(locale, "More records", "更多记录"),
            "rx-access-more",
        )
    } else {
        String::new()
    };
    let recent = record_list(
        overview.decisions.iter().take(8),
        |id| {
            url(
                Page::Diagnostics,
                &[("event", &id.to_string()), ("back", Page::Overview.path())],
            )
        },
        can_diagnose.then_some(Page::Overview.path()),
        locale,
        words(
            locale,
            "No access records have been received yet.",
            "还没有接入记录。",
        ),
    );
    let recent = section(locale.text("Recent access records"), &more, &recent);

    let metrics = [
        (Page::Devices, "Registered devices", "已登记设备", overview.device_count),
        (Page::Sessions, "Sessions without an end record", "未结束会话", overview.open_bindings),
        (Page::Network, "Switches and APs", "交换机与 AP", overview.nas_count),
        (Page::Enforcement, "Revocation queue", "撤销队列记录", overview.queued_revocations),
    ]
    .into_iter()
    .map(|(page, en, zh, number)| {
        format!(
            r#"<a class="rx-panel rx-metric" href="{}"><span>{}</span><strong>{number}</strong></a>"#,
            if page == Page::Sessions { "/console/sessions?open=open" } else { page.path() },
            words(locale, en, zh),
        )
    })
    .collect::<String>();

    let activity = if context.allows(OperatorCapability::Audit) {
        let activity = audit_table(overview.audit.iter().take(5), false, locale);
        let open_audit = link(
            Page::Audit.path(),
            locale.text("Open audit"),
            "rx-access-more",
        );
        section(
            locale.text("Recent operator activity"),
            &open_audit,
            &activity,
        )
    } else {
        String::new()
    };
    let attention = current::attention(&overview, locale);
    let enroll_notice = if context.enrollment_loopback_only {
        format!(
            r#"<div class="rx-panel rx-notice"><strong>{}</strong> {}</div>"#,
            words(
                locale,
                "Enrollment is bound to loopback only.",
                "证书签发服务当前仅监听本机回环（127.0.0.1 / ::1）。"
            ),
            words(
                locale,
                "Remote devices cannot reach /v1/enroll until [enrollment].bind uses a reachable LAN/IPv6 address.",
                "如需让外部真实终端领取证书，请将 radix.toml 中 [enrollment].bind 改为可达的局域网或 IPv6 地址并重启。"
            )
        )
    } else if !context.configured_enrollment {
        format!(
            r#"<div class="rx-panel rx-notice"><strong>{}</strong> {}</div>"#,
            words(locale, "Enrollment is disabled.", "证书签发服务未启用。"),
            words(
                locale,
                "Configure [enrollment] in radix.toml to onboard devices with one-time invitations.",
                "请在 radix.toml 中配置 [enrollment] 以支持终端自助领证。"
            )
        )
    } else {
        String::new()
    };
    let mut actions = Vec::new();
    if context.actor.access.level() == radix_store::OperatorLevel::Admin {
        actions.push(format!(
            r#"<a class="rx-button rx-primary" href="/console/owners#create-owner">{}</a>"#,
            words(locale, "Add owner", "+ 添加持有人")
        ));
        actions.push(format!(
            r#"<a class="rx-button" href="/console/devices#provision">{}</a>"#,
            words(locale, "Register device", "+ 登记终端")
        ));
    }
    if context.allows(OperatorCapability::IssueInvitation) && context.configured_enrollment {
        actions.push(format!(
            r#"<a class="rx-button" href="/console/credentials">{}</a>"#,
            words(locale, "Issue certificate link", "生成领证链接")
        ));
    }
    if can_diagnose {
        actions.push(format!(
            r#"<a class="rx-button" href="/console/diagnostics">{}</a>"#,
            words(locale, "Diagnose access", "排查接入失败")
        ));
    }
    if context.allows(OperatorCapability::RevokeDevice) {
        actions.push(format!(
            r#"<a class="rx-button" href="/console/enforcement">{}</a>"#,
            words(locale, "Revoke & disconnect", "吊销与断网对账")
        ));
    }
    let quick_actions = if actions.is_empty() {
        String::new()
    } else {
        format!(
            r#"<section class="rx-panel rx-access-panel">
                <div class="rx-panel-head"><h2>{}</h2></div>
                <div class="rx-actions">{}</div>
            </section>"#,
            words(locale, "Quick actions", "常用操作"),
            actions.join("")
        )
    };
    format!(
        r#"{enroll_notice}<div class="rx-metrics">{metrics}</div>{quick_actions}{attention}{search}{recent}{activity}"#
    )
}

fn section(title: &str, tools: &str, content: &str) -> String {
    format!(
        r#"<section class="rx-panel rx-access-panel">
            <div class="rx-panel-head"><h2>{title}</h2>{tools}</div>
            {content}
        </section>"#
    )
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
        records.iter(),
        |id| {
            filters.href(
                Page::Diagnostics,
                &[("event", &id.to_string()), ("back", &list_href)],
            )
        },
        Some(&list_href),
        locale,
        words(
            locale,
            "No matching records. Try a wider time range or check the switch name.",
            "没有匹配的接入记录。可以扩大时间范围，或核对交换机名称。",
        ),
    );
    let by_ip = super::ip_search_form("", switches, context);
    let by_ip_label = words(locale, "Search by IP address", "按 IP 地址查询");
    let counts = format!(
        r#"<div class="rx-access-summary"><span>{}</span>{}</div>"#,
        words(locale, "In this time range", "时段内合计"),
        summary_strip(summary, locale),
    );
    let compact = if filters.range.is_some()
        || filters.nas.is_some()
        || filters.from.is_some()
        || filters.status.is_some()
    {
        format!(
            r#"<button hidden class="rx-filter-summary" type="button" aria-expanded="false" aria-controls="access-filters"
            data-edit="{}" data-collapse="{}"><span></span><strong></strong></button>"#,
            words(locale, "Edit filters", "修改筛选"),
            words(locale, "Collapse", "收起筛选")
        )
    } else {
        String::new()
    };
    let results = section(
        locale.text("Access records"),
        &counts,
        &format!(
            r#"{compact}{search}
            <details class="rx-access-ip"><summary>{by_ip_label}</summary>{by_ip}</details>
            {rows}{}"#,
            context.pager(),
        ),
    );
    format!(r#"<div id="access-results" tabindex="-1">{results}</div>"#)
}

fn switch_field(switches: &[String], picked: &str, locale: Locale) -> String {
    let label = locale.text("Switch or access point");
    let all = words(locale, "All switches and APs", "全部交换机和 AP");
    let mut options = String::new();
    for switch in switches {
        let value = escape(switch);
        let selected = if switch == picked { " selected" } else { "" };
        let _ = write!(
            options,
            r#"<option value="{value}"{selected}>{value}</option>"#
        );
    }
    if !(1..=20).contains(&switches.len())
        || (!picked.is_empty() && !switches.iter().any(|switch| switch == picked))
    {
        return format!(
            r#"<label class="rx-field"><span>{label}</span>
            <input class="rx-input" type="search" name="nas" list="access-switches"
                value="{}" placeholder="{all}" maxlength="256" spellcheck="false">
            <datalist id="access-switches">{options}</datalist></label>"#,
            escape(picked),
        );
    }
    // The list is small enough to show every registered switch. Preserve
    // exact searches for equipment no longer in the list as well.
    format!(
        r#"<div class="rx-field" data-access-switch>
            <div><label for="access-nas">{label}</label>
                <button type="button" hidden data-switch-mode data-pick="{choose}">{manual}</button></div>
            <select class="rx-select" id="access-nas" name="nas">
                <option value="">{all}</option>{options}
            </select>
        </div>"#,
        choose = words(locale, "Use list", "从列表选"),
        manual = words(locale, "Enter name", "手动输入"),
    )
}

fn filter_form(switches: &[String], context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
    let picked = context.filters.nas.unwrap_or_default();
    let switch = switch_field(switches, picked, locale);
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
    format!(
        r#"<form id="access-filters" class="rx-access-filters" action="/console/diagnostics#access-results" method="get" data-access-filters>
            {save_limit}
            {range}
            {switch}
            {status}
            <div class="rx-access-custom-time" data-access-custom>
                <label class="rx-field">
                    <span>{from_label} <span data-access-utc>(UTC)</span></span>
                    <input class="rx-input" name="from" type="datetime-local" value="{from}">
                </label>
                <label class="rx-field">
                    <span>{to_label} <span data-access-utc>(UTC)</span> <small hidden data-access-minute>{minute}</small></span>
                    <input class="rx-input" name="to" type="datetime-local" value="{to}">
                </label>
                {zone}
                <noscript><p class="rx-muted">{no_script}</p></noscript>
            </div>
            <button class="rx-button rx-primary" type="submit">{search}</button>
        </form>"#,
        from_label = words(locale, "From", "开始时间"),
        to_label = words(locale, "Through", "结束时间"),
        minute = words(locale, "Blank for one minute", "留空只查这一分钟"),
        zone = time_zone(locale),
        no_script = words(
            locale,
            "Enter both UTC times for a custom range.",
            "自定义时间请填写起止时间，使用 UTC。"
        ),
        search = words(locale, "Search", "查询"),
    )
}

fn summary_strip(summary: &ConsoleAccessSummary, locale: Locale) -> String {
    let accepted = match locale {
        Locale::En => format!("{} allowed", summary.accepted),
        Locale::Zh => format!("允许 {}", summary.accepted),
    };
    let denied = match locale {
        Locale::En => format!("{} denied", summary.rejected),
        Locale::Zh => format!("拒绝 {}", summary.rejected),
    };
    let accepted_tone = Tone::Neutral;
    let denied_tone = if summary.rejected > 0 {
        Tone::Bad
    } else {
        Tone::Neutral
    };
    format!(
        "{}{}",
        badge(&accepted, accepted_tone),
        badge(&denied, denied_tone)
    )
}

fn record_list<'a>(
    rows: impl IntoIterator<Item = &'a ConsoleAccessEvent>,
    event_href: impl Fn(i64) -> String,
    back: Option<&str>,
    locale: Locale,
    empty: &str,
) -> String {
    let mut rows = rows.into_iter().peekable();
    if rows.peek().is_none() {
        return format!(r#"<p class="rx-empty">{}</p>"#, escape(empty));
    }
    let device_header = back.map_or_else(String::new, |_| {
        format!(
            r#"<th scope="col" class="rx-access-target">{}</th><th scope="col" class="rx-access-view">{}</th>"#,
            words(locale, "Device / Type", "设备 / 类型"),
            words(locale, "Details", "详情"),
        )
    });
    let mut html = format!(
        r#"<table class="rx-access-table" role="table">
            <thead><tr>
                <th scope="col" class="rx-access-number">{}</th>
                <th scope="col" class="rx-access-at">{} <small data-access-clock>UTC</small></th>
                <th scope="col" class="rx-access-switch">{}</th>
                <th scope="col" class="rx-access-result">{}</th>
                <th scope="col">{}</th>
                {device_header}
            </tr></thead>"#,
        words(locale, "No.", "编号"),
        locale.text("Time"),
        words(locale, "Switch / AP", "交换机 / AP"),
        words(locale, "Result then", "当时结果"),
        words(locale, "Reason / VLAN", "接入说明"),
    );
    for row in rows {
        let id = row.trace_id;
        let number = if back.is_some() {
            format!(
                r#"<a href="{}" data-access-event="{id}" title="{}">#{id}</a>"#,
                escape(&event_href(id)),
                words(locale, "Open record", "单独查看记录"),
            )
        } else {
            format!("#{id}")
        };
        let reason = match row.granted_vlan {
            Some(vlan) => code(&format!("VLAN {vlan}")),
            None => reason_text(&row.decision, locale).to_owned(),
        };
        let _ = write!(
            html,
            r#"<tbody><tr class="rx-access-row">
                <th scope="row" id="access-number-{id}" class="rx-access-number">{number}</th>
                <td class="rx-access-at">{}</td>
                <td class="rx-access-switch"><span>{} </span><strong>{}</strong></td>
                <td class="rx-access-result">{}</td>
                <td class="rx-access-reason">{reason}</td>"#,
            record_time(row.created_at, locale),
            words(locale, "Via", "经由"),
            escape(&row.nas_id),
            result_badge(&row.decision, locale),
        );
        if let Some(back) = back {
            let _ = write!(
                html,
                r#"<td class="rx-access-target">{}</td>
                    <td class="rx-access-view">
                        <button type="button" hidden data-access-toggle="{id}" aria-expanded="false"
                            aria-controls="access-inline-{id}" aria-describedby="access-number-{id}">
                            <span>{}</span><span>{}</span>
                        </button>
                    </td>
                </tr>
                <tr class="rx-access-inline" id="access-inline-{id}" hidden>
                    <td colspan="7"><div class="rx-access-context">{}{}</div></td>"#,
                device_link(row, back, locale),
                words(locale, "Show", "展开"),
                words(locale, "Hide", "收起"),
                guidance(row, locale),
                request_facts(row, locale),
            );
        }
        html.push_str("</tr></tbody>");
    }
    html.push_str("</table>");
    html
}

fn request_facts(row: &ConsoleAccessEvent, locale: Locale) -> String {
    let vlan = row
        .granted_vlan
        .map_or_else(|| "—".to_string(), |vlan| format!("VLAN {vlan}"));
    facts(
        locale,
        &[
            ("Granted VLAN", vlan),
            ("Session record", session_status(row, locale).to_owned()),
            (
                "Switch protocol",
                format!(
                    "{} · {}",
                    transport(&row.transport),
                    family(locale, row.family)
                ),
            ),
            ("Decision code", code(&row.decision)),
        ],
    )
}

fn detail(row: &ConsoleAccessEvent, back: &str, locale: Locale) -> String {
    let summary = facts(
        locale,
        &[
            ("Record number", code(&format!("#{}", row.trace_id))),
            ("Time", record_time(row.created_at, locale)),
            ("Switch or access point", escape(&row.nas_id)),
            ("Device", device_link(row, back, locale)),
        ],
    );
    format!(
        r#"<section class="rx-panel rx-stack rx-access-detail" id="access-event-detail">
            <div class="rx-panel-head"><h2>{}</h2>{}</div>
            <div class="rx-access-context">{summary}{}</div>
            {}
        </section>"#,
        reason_text(&row.decision, locale),
        result_badge(&row.decision, locale),
        request_facts(row, locale),
        guidance(row, locale),
    )
}

fn guidance(row: &ConsoleAccessEvent, locale: Locale) -> String {
    let next_label = words(locale, "What to check next", "下一步检查");
    let next = next_step(&row.decision, locale);
    let nearby = utc_minute(row.created_at.saturating_sub(600).max(0))
        .zip(utc_minute(row.created_at.saturating_add(600)))
        .map_or_else(String::new, |(from, to)| {
            let href = url(
                Page::Diagnostics,
                &[
                    ("range", "custom"),
                    ("from", &from),
                    ("to", &to),
                    ("nas", &row.nas_id),
                ],
            );
            link(
                &href,
                words(
                    locale,
                    "Same switch, 10 minutes before and after",
                    "查看同一接入点前后 10 分钟的记录",
                ),
                "rx-access-more",
            )
        });
    format!(r#"<div class="rx-access-next"><h3>{next_label}</h3><p>{next}</p>{nearby}</div>"#,)
}

fn device_link(row: &ConsoleAccessEvent, back: &str, locale: Locale) -> String {
    let Some(id) = row.device_id.as_deref() else {
        return format!(
            r#"<span class="rx-muted">{}</span>"#,
            words(locale, "Device not confirmed", "设备未确认"),
        );
    };
    let href = url(Page::Devices, &[("device", id), ("back", back)]);
    let name = escape(
        row.device_name
            .as_deref()
            .unwrap_or_else(|| locale.text("Unnamed device")),
    );
    let identifier = row.device_name.as_deref().map_or_else(
        || format!(r#"<span class="rx-muted"> · {}</span>"#, escape(id)),
        |_| String::new(),
    );
    let kind = row.device_type.as_deref().map_or_else(String::new, |kind| {
        format!(r#"<span class="rx-muted"> · {}</span>"#, escape(kind))
    });
    format!(
        r#"<span class="rx-access-device"><a href="{}" data-access-device>{name}</a>{identifier}{kind}</span>"#,
        escape(&href),
    )
}

fn result_badge(decision: &str, locale: Locale) -> String {
    if decision == "accept" {
        badge(words(locale, "Allowed", "当时允许"), Tone::Neutral)
    } else {
        badge(words(locale, "Denied", "当时拒绝"), Tone::Bad)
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
        "accept" => ("Access was allowed", "当时允许接入"),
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
            "核对员工使用的设备和证书撤销原因。确认允许接入后，重新登记并签发证书。",
        ),
        "reject_expired" => (
            "Check which certificate the device used. If none remain valid, ask an administrator to verify the device and reissue a certificate.",
            "核对终端当时使用的证书。如果证书全部过期，请联系管理员核验设备身份后重新签发。",
        ),
        "reject_not_yet_valid" => (
            "Check the device clock and retry after the certificate becomes valid.",
            "检查终端时间，等证书生效后重试。",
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
