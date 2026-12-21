//! Shared HTML layout and form primitives for the local operator console.

use super::http::Asset;
use super::{BackTarget, Page, pages};
use radix_store::{OperatorAccess, OperatorLevel};
use std::fmt::Write as _;

mod i18n;

pub(super) fn asset(kind: Asset) -> (&'static str, &'static [u8]) {
    match kind {
        Asset::Styles => (
            "text/css; charset=utf-8",
            concat!(
                include_str!("../../assets/console/console.css"),
                "\n",
                include_str!("../../assets/console/access.css"),
                "\n",
                include_str!("../../assets/console/inventory.css"),
            )
            .as_bytes(),
        ),
        Asset::Script => (
            "text/javascript; charset=utf-8",
            include_bytes!("../../assets/console/console.js"),
        ),
        Asset::PasskeyScript => (
            "text/javascript; charset=utf-8",
            include_bytes!("../../assets/console/passkeys.js"),
        ),
        Asset::EnrollScript => (
            "text/javascript; charset=utf-8",
            include_bytes!("../../assets/console/enroll.js"),
        ),
        Asset::LogoSvg => (
            "image/svg+xml; charset=utf-8",
            include_bytes!("../../assets/console/logo.svg"),
        ),
        Asset::FaviconSvg => (
            "image/svg+xml; charset=utf-8",
            include_bytes!("../../assets/console/favicon.svg"),
        ),
        Asset::FaviconIco => (
            "image/x-icon",
            include_bytes!("../../assets/console/favicon.ico"),
        ),
        Asset::Icon32 => (
            "image/png",
            include_bytes!("../../assets/console/icon-32.png"),
        ),
        Asset::AppleTouchIcon => (
            "image/png",
            include_bytes!("../../assets/console/apple-touch-icon.png"),
        ),
        Asset::Icon192 => (
            "image/png",
            include_bytes!("../../assets/console/icon-192.png"),
        ),
        Asset::Icon512 => (
            "image/png",
            include_bytes!("../../assets/console/icon-512.png"),
        ),
        Asset::IconMaskable512 => (
            "image/png",
            include_bytes!("../../assets/console/icon-maskable-512.png"),
        ),
        Asset::Manifest => (
            "application/manifest+json; charset=utf-8",
            include_bytes!("../../assets/console/site.webmanifest"),
        ),
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Preferences {
    pub locale: Locale,
    pub theme: Theme,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Locale {
    #[default]
    En,
    Zh,
}

impl Locale {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Zh => "zh-CN",
        }
    }

    pub(super) fn parse(value: &str) -> Option<Self> {
        match value {
            "en" => Some(Self::En),
            "zh-CN" => Some(Self::Zh),
            _ => None,
        }
    }

    /// Translate console message labels. Record data is escaped separately.
    pub(super) fn text(self, message: &str) -> &str {
        match self {
            Self::En => message,
            Self::Zh => i18n::chinese(message),
        }
    }

    pub(super) fn badge(self, label: &str, tone: Tone) -> String {
        badge(self.text(label), tone)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

impl Theme {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    pub(super) fn parse(value: &str) -> Option<Self> {
        match value {
            "system" => Some(Self::System),
            "light" => Some(Self::Light),
            "dark" => Some(Self::Dark),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Chrome {
    pub preferences: Preferences,
    pub managed_accounts: bool,
    pub passkeys: bool,
    pub restricted: bool,
}

const WORKSPACE: &[Page] = &[
    Page::Overview,
    Page::Diagnostics,
    Page::Owners,
    Page::Devices,
    Page::Sessions,
    Page::Network,
];
const ACCESS_CONTROL: &[Page] = &[Page::Credentials, Page::Policies, Page::Enforcement];
const OPERATIONS: &[Page] = &[Page::Audit, Page::System, Page::Operators];

const ICON_MENU: &str = r#"<svg class="rx-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg>"#;
const ICON_CHEVRON_RIGHT: &str = r#"<svg class="rx-icon rx-icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9.5 6.5L15 12l-5.5 5.5"/></svg>"#;
const ICON_CHEVRON_DOWN: &str = r#"<svg class="rx-icon rx-icon-xs" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6.5 9.5L12 15l5.5-5.5"/></svg>"#;
const ICON_SETTINGS: &str = r#"<svg class="rx-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.08a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51h.08a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.08a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z"/></svg>"#;
const ICON_PREFERENCES: &str = r#"<svg class="rx-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5a13 13 0 0 1 0 17M12 3.5a13 13 0 0 0 0 17"/></svg>"#;
const ICON_LOGOUT: &str = r#"<svg class="rx-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 4.5H6A1.5 1.5 0 0 0 4.5 6v12A1.5 1.5 0 0 0 6 19.5h4M15.5 16l4-4-4-4M19.5 12H9.5"/></svg>"#;

fn nav_icon(page: Page) -> &'static str {
    match page {
        Page::Overview => concat!(
            r#"<svg class="rx-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.5"/>"#,
            "</svg>"
        ),
        Page::Owners => concat!(
            r#"<svg class="rx-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<circle cx="9" cy="8" r="3.5"/><path d="M2.5 19.5a6.5 6.5 0 0 1 13 0"/><circle cx="17" cy="9.5" r="2.5"/><path d="M16.5 19.5h5a4.5 4.5 0 0 0-3.8-4.4"/>"#,
            "</svg>"
        ),
        Page::Devices => concat!(
            r#"<svg class="rx-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<rect x="3" y="4.5" width="18" height="12" rx="2"/><path d="M2 19.5h20"/>"#,
            "</svg>"
        ),
        Page::Sessions => concat!(
            r#"<svg class="rx-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<path d="M3 12h4l2.5-6 4.5 12 2.5-6H21"/>"#,
            "</svg>"
        ),
        Page::Network => concat!(
            r#"<svg class="rx-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<rect x="3.5" y="4" width="17" height="6" rx="1.5"/><rect x="3.5" y="14" width="17" height="6" rx="1.5"/><path d="M7.5 7h.01M7.5 17h.01M12 10v4"/>"#,
            "</svg>"
        ),
        Page::Credentials => concat!(
            r#"<svg class="rx-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<circle cx="8.5" cy="15.5" r="4.5"/><path d="M12 12l8-8m-3 3l2.5 2.5M15.5 8.5L18 11"/>"#,
            "</svg>"
        ),
        Page::Policies => concat!(
            r#"<svg class="rx-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<path d="M12 3l7.5 3v5.5c0 4.6-3.1 8.4-7.5 9.5-4.4-1.1-7.5-4.9-7.5-9.5V6L12 3Z"/><path d="M9 12.2l2 2 4-4.2"/>"#,
            "</svg>"
        ),
        Page::Enforcement => concat!(
            r#"<svg class="rx-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<rect x="5" y="11" width="14" height="9.5" rx="2"/><path d="M8.5 11V7.5a3.5 3.5 0 0 1 7 0V11"/>"#,
            "</svg>"
        ),
        Page::Diagnostics => concat!(
            r#"<svg class="rx-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<circle cx="11" cy="11" r="6.5"/><path d="M20 20l-4.2-4.2M11 8v6M8 11h6"/>"#,
            "</svg>"
        ),
        Page::Audit => concat!(
            r#"<svg class="rx-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<path d="M6 3.5h9l3.5 3.5V20a1.5 1.5 0 0 1-1.5 1.5H6A1.5 1.5 0 0 1 4.5 20V5A1.5 1.5 0 0 1 6 3.5Z"/><path d="M8.5 11h7M8.5 15h5"/>"#,
            "</svg>"
        ),
        Page::System => concat!(
            r#"<svg class="rx-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<path d="M4 7h10M18 7h2M4 17h4M12 17h8"/><circle cx="16" cy="7" r="2"/><circle cx="10" cy="17" r="2"/>"#,
            "</svg>"
        ),
        Page::Operators => concat!(
            r#"<svg class="rx-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<circle cx="9.5" cy="8.5" r="3.25"/><path d="M3.5 19.5a6 6 0 0 1 12 0"/><path d="M16.5 6.5a2.75 2.75 0 0 1 0 5.2M18 19.5a4.5 4.5 0 0 0-2.5-4"/>"#,
            "</svg>"
        ),
        Page::Account => concat!(
            r#"<svg class="rx-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<circle cx="12" cy="8.5" r="3.5"/><path d="M5 19.5a7 7 0 0 1 14 0"/>"#,
            "</svg>"
        ),
    }
}

pub(super) struct Actor<'a> {
    pub id: &'a str,
    pub display_name: Option<&'a str>,
    pub access: OperatorAccess,
    pub csrf: &'a str,
}

pub(super) fn level_label(level: OperatorLevel) -> &'static str {
    match level {
        OperatorLevel::Viewer => "Viewer",
        OperatorLevel::Operator => "Operator",
        OperatorLevel::Admin => "Admin",
    }
}

#[derive(Clone, Copy)]
pub(super) enum Tone {
    Good,
    Warn,
    Bad,
    Neutral,
    Info,
}

/// Escape HTML text and values in quoted attributes. URL values also need a trusted scheme and path.
pub(super) fn escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

pub(super) fn csrf_field(csrf: &str) -> String {
    format!(
        r#"<input type="hidden" name="csrf" value="{}">"#,
        escape(csrf)
    )
}

pub(super) fn badge(label: &str, tone: Tone) -> String {
    let class = match tone {
        Tone::Good => "rx-good",
        Tone::Warn => "rx-warn",
        Tone::Bad => "rx-bad",
        Tone::Neutral => "rx-neutral",
        Tone::Info => "rx-info",
    };
    format!(r#"<span class="rx-badge {class}">{}</span>"#, escape(label))
}

fn brand_mark(size: u16, class: &str) -> String {
    format!(
        r#"<img class="{class}" src="/console/assets/logo.svg" alt="" width="{size}" height="{size}">"#
    )
}

fn avatar_initial(name: &str) -> char {
    name.chars()
        .find(|character| character.is_ascii_alphanumeric())
        .map_or('R', |character| character.to_ascii_uppercase())
}

fn document(title: &str, body: &str, preferences: Preferences, passkeys: bool) -> String {
    let title = escape(title);
    let lang = preferences.locale.as_str();
    let theme = preferences.theme.as_str();
    let passkey_script = if passkeys {
        r#"<script src="/console/assets/passkeys.js" defer></script>"#
    } else {
        ""
    };
    format!(
        r##"<!doctype html>
<html lang="{lang}" data-theme="{theme}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · Radix</title>
<link rel="icon" href="/console/assets/favicon.svg" type="image/svg+xml">
<link rel="icon" href="/console/assets/favicon.ico" sizes="48x48">
<link rel="icon" href="/console/assets/icon-32.png" type="image/png" sizes="32x32">
<link rel="apple-touch-icon" href="/console/assets/apple-touch-icon.png" sizes="180x180">
<link rel="manifest" href="/console/assets/site.webmanifest">
<meta name="theme-color" content="#17151e" media="(prefers-color-scheme: dark)">
<meta name="theme-color" content="#f6f6fa" media="(prefers-color-scheme: light)">
<link rel="stylesheet" href="/console/assets/console.css">
<script src="/console/assets/console.js" defer></script>
{passkey_script}
</head>
<body id="radix-console">{body}</body>
</html>"##,
    )
}

fn navigation(active: Page, locale: Locale, chrome: Chrome, access: OperatorAccess) -> String {
    let mut markup = format!(
        r#"<nav class="rx-nav" aria-label="{}">"#,
        locale.text("Console pages")
    );
    if chrome.restricted {
        let _ = write!(
            markup,
            r#"<div class="rx-nav-restricted"><strong>{}</strong><p>{}</p></div>"#,
            locale.text("Password update required"),
            locale.text("Complete the password change before using other console pages."),
        );
    } else {
        for (group, pages) in [
            ("Workspace", WORKSPACE),
            ("Access control", ACCESS_CONTROL),
            ("Operations", OPERATIONS),
        ] {
            nav_group(&mut markup, active, locale, group, pages, chrome, access);
        }
    }
    markup.push_str("</nav>");
    markup
}

fn nav_group(
    markup: &mut String,
    active: Page,
    locale: Locale,
    name: &str,
    pages: &[Page],
    chrome: Chrome,
    access: OperatorAccess,
) {
    let visible: Vec<Page> = pages
        .iter()
        .copied()
        .filter(|page| page.allows(access) && (*page != Page::Operators || chrome.managed_accounts))
        .collect();
    if visible.is_empty() {
        return;
    }
    let _ = write!(
        markup,
        r#"<div class="rx-navgroup"><span class="rx-nav-label">{}</span>"#,
        locale.text(name)
    );
    for page in visible {
        let current = if page == active {
            r#" aria-current="page""#
        } else {
            ""
        };
        let _ = write!(
            markup,
            r#"<a href="{}"{current}><span class="rx-glyph" aria-hidden="true">{}</span><span>{}</span></a>"#,
            page.path(),
            nav_icon(page),
            locale.text(page.label())
        );
    }
    markup.push_str("</div>");
}

fn preferences_form(preferences: Preferences, next: &str) -> String {
    let locale = preferences.locale;
    let selected = |set| if set { " selected" } else { "" };
    let english = selected(locale == Locale::En);
    let chinese = selected(locale == Locale::Zh);
    let system = selected(preferences.theme == Theme::System);
    let light = selected(preferences.theme == Theme::Light);
    let dark = selected(preferences.theme == Theme::Dark);
    format!(
        r#"<details class="rx-preferences">
  <summary class="rx-button rx-quiet rx-top-action">{icon}<span>{preferences_label}</span>{chevron}</summary>
  <form class="rx-preferences-panel rx-stack" method="get" action="/console/preferences">
    <input type="hidden" name="next" value="{next}">
    <label class="rx-field"><span>{language}</span><select class="rx-select" name="locale">
      <option value="en" lang="en"{english}>English</option><option value="zh-CN" lang="zh-CN"{chinese}>简体中文</option>
    </select></label>
    <label class="rx-field"><span>{theme}</span><select class="rx-select" name="theme">
      <option value="system"{system}>{system_label}</option><option value="light"{light}>{light_label}</option><option value="dark"{dark}>{dark_label}</option>
    </select></label>
    <button class="rx-button rx-primary" type="submit">{apply}</button>
  </form>
</details>"#,
        icon = ICON_PREFERENCES,
        chevron = ICON_CHEVRON_DOWN,
        preferences_label = locale.text("Preferences"),
        next = escape(next),
        language = locale.text("Language"),
        theme = locale.text("Theme"),
        system_label = locale.text("System theme"),
        light_label = locale.text("Light"),
        dark_label = locale.text("Dark"),
        apply = locale.text("Apply preferences"),
    )
}

pub(super) struct Heading<'a> {
    pub title: &'a str,
    pub description: &'a str,
    /// Pre-rendered status and navigation from the console helpers.
    pub badges: &'a str,
    pub back: Option<&'a str>,
}

/// `body` is markup assembled by a page renderer from escaped values.
pub(super) fn layout(
    page: Page,
    actor: Actor<'_>,
    heading: Heading<'_>,
    body: &str,
    chrome: Chrome,
) -> String {
    let locale = chrome.preferences.locale;
    let nav = navigation(page, locale, chrome, actor.access);
    let breadcrumb = locale.text(page.label());
    let Heading {
        title,
        description,
        badges,
        back,
    } = heading;
    let back = back.unwrap_or_default();
    let escaped_title = escape(title);
    let description = if description.is_empty() {
        String::new()
    } else {
        format!("<p>{}</p>", escape(description))
    };
    let raw_operator = actor.display_name.unwrap_or(actor.id);
    let operator = escape(raw_operator);
    let initial = avatar_initial(raw_operator);
    let level = actor.access.level();
    let role = locale.badge(
        level_label(level),
        if level == OperatorLevel::Viewer {
            Tone::Neutral
        } else {
            Tone::Info
        },
    );
    let account_entry = if chrome.managed_accounts {
        let current = if page == Page::Account {
            r#" aria-current="page""#
        } else {
            ""
        };
        let settings_label = locale.text("Operator settings");
        format!(
            r#"<a class="rx-account-trigger" href="/console/account"{current} title="{settings_label}"><span class="rx-avatar" aria-hidden="true">{initial}</span><span class="rx-account-identity"><code>{operator}</code>{role}</span><span class="rx-account-action">{ICON_SETTINGS}<span class="rx-account-action-label">{settings_label}</span></span></a>"#
        )
    } else {
        format!(
            r#"<div class="rx-account-chip"><span class="rx-avatar" aria-hidden="true">{initial}</span><span class="rx-account-identity"><code>{operator}</code>{role}</span></div>"#
        )
    };
    let console_root = if chrome.restricted {
        format!(
            r#"<span class="rx-desktop-location">{}</span>"#,
            locale.text("Console")
        )
    } else {
        format!(
            r#"<a class="rx-desktop-location" href="/console/">{}</a>"#,
            locale.text("Console")
        )
    };
    let csrf = csrf_field(actor.csrf);
    let preferences = preferences_form(chrome.preferences, page.path());
    let logo = brand_mark(28, "rx-mark");
    let mobile_logo = brand_mark(22, "rx-mobile-mark");
    document(
        title,
        &format!(
            r##"<a href="#rx-main" class="rx-skip">{skip}</a>
<div class="rx-shell">
  <aside class="rx-sidebar" aria-label="{navigation}">
    <div class="rx-sidebar-head">
      <a class="rx-brand" href="/console/">{logo}<strong>Radix</strong><span>{product}</span></a>
    </div>
    {nav}
    <p class="rx-sidefoot"><span>{console_footer}</span><code>v{version}</code></p>
  </aside>
  <header class="rx-top">
    <div class="rx-top-start">
      <details class="rx-mobile-nav"><summary class="rx-button rx-mobile-trigger">{ICON_MENU}<span>{menu}</span></summary>{nav}</details>
      <nav class="rx-location" aria-label="{breadcrumb_label}"><span class="rx-mobile-brand">{mobile_logo}<span>Radix</span></span>{console_root}<span class="rx-sep" aria-hidden="true">{ICON_CHEVRON_RIGHT}</span><strong>{breadcrumb}</strong></nav>
    </div>
    <div class="rx-session">
      {account_entry}
      <span class="rx-top-divider" aria-hidden="true"></span>
      {preferences}
      <form action="/console/logout" method="post" data-console-submit-once>{csrf}<button type="submit" class="rx-button rx-quiet rx-top-action rx-logout">{ICON_LOGOUT}<span>{logout}</span></button></form>
    </div>
  </header>
  <main class="rx-main" id="rx-main">
    <header class="rx-pagehead">{back}<div class="rx-heading"><h1>{escaped_title}</h1>{badges}</div>{description}</header>
    {body}
  </main>
</div>"##,
            skip = locale.text("Skip to content"),
            navigation = locale.text("Console navigation"),
            console_footer = locale.text("Local management console"),
            version = env!("CARGO_PKG_VERSION"),
            product = locale.text("Network access"),
            menu = locale.text("Menu"),
            breadcrumb_label = locale.text("Breadcrumb"),
            logout = locale.text("Sign out"),
        ),
        chrome.preferences,
        chrome.passkeys,
    )
}

fn standalone(title: &str, body: &str, preferences: Preferences, passkeys: bool) -> String {
    let choices = preferences_form(preferences, "/console/login");
    let logo = brand_mark(30, "rx-mark");
    document(
        title,
        &format!(
            r#"<main class="rx-standalone">
  <section class="rx-panel rx-entry rx-stack" aria-labelledby="rx-entry-title">
    <div class="rx-entry-top"><a class="rx-brand" href="/console/">{logo}<strong>Radix</strong></a>{choices}</div>
    <h1 id="rx-entry-title">{}</h1>
    {body}
  </section>
</main>"#,
            escape(title),
        ),
        preferences,
        passkeys,
    )
}

fn login_feedback(locale: Locale, error: Option<&str>) -> String {
    error.map_or_else(String::new, |message| {
        format!(
            r#"<p class="rx-notice rx-bad" role="alert">{}</p>"#,
            escape(locale.text(message))
        )
    })
}

fn login_status(locale: Locale) -> String {
    format!(
        r#"<p class="rx-muted" role="status" data-login-status data-unavailable="{}" data-retry="{}" hidden></p>"#,
        escape(
            locale.text("Could not refresh the sign-in page. Check your connection and try again.")
        ),
        escape(locale.text("Sign-in page refreshed. Use your passkey again.")),
    )
}

pub(super) fn login(csrf: &str, error: Option<&str>, preferences: Preferences) -> String {
    let locale = preferences.locale;
    let feedback = login_feedback(locale, error);
    let csrf = csrf_field(csrf);
    standalone(
        locale.text("Sign in"),
        &format!(
            r#"<p class="rx-muted">{description}</p>
{feedback}
<form class="rx-stack" action="/console/login" method="post" data-console-submit-once>
  {csrf}
  <label class="rx-field"><span>{token_label}</span>
    <input class="rx-input rx-code" name="token" type="password" minlength="64" maxlength="64" pattern="[0-9A-Fa-f]{{64}}" autocomplete="off" autocapitalize="none" spellcheck="false" required>
  </label>
  <div class="rx-actions"><button class="rx-button rx-primary" type="submit">{submit}</button></div>
  {login_status}
</form>"#,
            login_status = login_status(locale),
            description =
                locale.text("Enter the access token issued for your local operator account."),
            token_label = locale.text("Operator access token"),
            submit = locale.text("Sign in"),
        ),
        preferences,
        false,
    )
}

pub(super) fn passkey_status_attributes(locale: Locale) -> String {
    let unsupported =
        escape(locale.text("Passkeys require a compatible browser and a secure connection."));
    let running = escape(locale.text("Waiting for your passkey…"));
    let failed = escape(locale.text("Passkey verification failed. Try again."));
    let canceled = escape(locale.text("The passkey request was canceled or timed out."));
    format!(
        r#"data-passkey-unsupported="{unsupported}" data-passkey-running="{running}" data-passkey-failed="{failed}" data-passkey-canceled="{canceled}""#
    )
}

pub(super) fn managed_login(
    csrf: &str,
    error: Option<&str>,
    preferences: Preferences,
    passkeys: bool,
) -> String {
    let locale = preferences.locale;
    let feedback = login_feedback(locale, error);
    let attributes = if passkeys {
        format!(" data-passkey-login {}", passkey_status_attributes(locale))
    } else {
        String::new()
    };
    let passkey_button = if passkeys {
        format!(
            r#"<button class="rx-button" type="button" data-passkey-submit>{}</button>"#,
            locale.text("Use passkey")
        )
    } else {
        String::new()
    };
    let status = if passkeys {
        r#"<p class="rx-muted" data-passkey-status role="status"></p>"#
    } else {
        ""
    };
    let csrf = csrf_field(csrf);
    standalone(
        locale.text("Sign in"),
        &format!(
            r#"<p class="rx-muted">{description}</p>
{feedback}
<form class="rx-stack" action="/console/login" method="post" data-console-submit-once{attributes}>
  {csrf}
  <label class="rx-field"><span>{username}</span><input class="rx-input" name="username" autocomplete="username{webauthn}" autocapitalize="none" spellcheck="false" maxlength="64" required></label>
  <label class="rx-field"><span>{password}</span><input class="rx-input" name="password" type="password" autocomplete="current-password" maxlength="128" required></label>
  <div class="rx-actions"><button class="rx-button rx-primary" type="submit">{submit}</button>{passkey_button}</div>
  {login_status}
  {status}
</form>"#,
            login_status = login_status(locale),
            description = locale.text("Sign in with your operator account."),
            username = locale.text("Username"),
            password = locale.text("Password"),
            submit = locale.text("Sign in"),
            webauthn = if passkeys { " webauthn" } else { "" },
        ),
        preferences,
        passkeys,
    )
}

pub(super) fn enroll_page(preferences: Preferences) -> String {
    let locale = preferences.locale;
    let t = |en, zh| match locale {
        Locale::En => en,
        Locale::Zh => zh,
    };
    standalone(
        t("Get network certificate", "自助领取网络证书"),
        &format!(
            r#"<div id="radix-enroll-app" class="rx-stack">
<p class="rx-muted">{intro}</p>
<div class="rx-stack">
  <label class="rx-field"><span>{code_label}</span>
    <input id="enroll-token" class="rx-input rx-code" type="text" maxlength="64" autocomplete="off" spellcheck="false" placeholder="{code_ph}">
  </label>
  <div class="rx-actions">
    <button id="enroll-check" class="rx-button" type="button">{check_btn}</button>
  </div>
</div>
<p id="enroll-status" class="rx-notice" hidden></p>
<section id="enroll-device-card" class="rx-panel rx-stack" hidden>
  <h2>{confirm_title}</h2>
  <dl id="enroll-device-facts" class="rx-facts"></dl>
  <p class="rx-muted">{local_key_note}</p>
  <div class="rx-actions">
    <button id="enroll-issue" class="rx-button rx-primary" type="button">{issue_btn}</button>
  </div>
</section>
<section id="enroll-result-card" class="rx-panel rx-stack" hidden>
  <h2>{done_title}</h2>
  <p class="rx-muted">{done_note}</p>
  <label class="rx-field"><span>{pwd_label}</span>
    <div class="rx-actions">
      <input id="enroll-p12-password" class="rx-input rx-code" type="text" readonly spellcheck="false">
      <button id="enroll-copy-pwd" class="rx-button" type="button">{copy_pwd}</button>
    </div>
  </label>
  <div class="rx-stack">
    <strong>{apple_title}</strong>
    <p class="rx-muted">{apple_note}</p>
    <div class="rx-actions">
      <button id="dl-mobileconfig" class="rx-button" type="button">{dl_apple}</button>
    </div>
  </div>
  <div class="rx-stack">
    <strong>{win_title}</strong>
    <p class="rx-muted">{win_note}</p>
    <div class="rx-actions">
      <button id="dl-p12" class="rx-button" type="button">{dl_p12}</button>
    </div>
  </div>
  <details>
    <summary>{linux_title}</summary>
    <div class="rx-actions">
      <button id="dl-pem" class="rx-button rx-quiet" type="button">device.pem</button>
      <button id="dl-key" class="rx-button rx-quiet" type="button">device.key</button>
      <button id="dl-ca" class="rx-button rx-quiet" type="button">ca.pem</button>
      <button id="dl-wpa" class="rx-button rx-quiet" type="button">wpa_supplicant.conf</button>
    </div>
  </details>
</section>
<script src="/console/assets/enroll.js" defer></script>
</div>"#,
            intro = t(
                "Generate your device key locally in this browser and download an installable network certificate package.",
                "无需命令行。直接在当前浏览器本机生成设备私钥，一键领取并下载可双击安装的网络证书包。"
            ),
            code_label = t(
                "One-time enrollment code",
                "一次性领证码（通过管理员链接打开时自动填入）"
            ),
            code_ph = t(
                "64-character code from your administrator",
                "粘贴管理员提供的 64 位领证码"
            ),
            check_btn = t("Verify enrollment link", "校验领证链接"),
            confirm_title = t("Confirm your device", "确认待领证终端"),
            local_key_note = t(
                "Your private key is generated inside this browser and never sent to the server.",
                "安全说明：设备私钥仅在你的本机浏览器中生成，服务器绝不接触私钥。"
            ),
            issue_btn = t(
                "Generate & download network certificate",
                "一键生成并领取网络证书"
            ),
            done_title = t("Certificate ready to install", "证书已生成，请下载安装"),
            done_note = t(
                "Save your installer now. This page cannot be reloaded to recover the private key.",
                "请立即保存下方安装包。关闭或刷新本页后无法再次找回本机私钥。"
            ),
            pwd_label = t(
                "One-time certificate bundle password (for .p12 import)",
                "证书包导入密码（导入 .p12 时使用，.mobileconfig 已自动内置）"
            ),
            copy_pwd = t("Copy password", "复制密码"),
            apple_title = t(
                "macOS / iOS / iPadOS (Recommended for Apple)",
                "macOS / iOS / iPadOS（苹果设备推荐）"
            ),
            apple_note = t(
                "Double-click the downloaded .mobileconfig file to install the CA certificate, your device certificate, and 802.1X settings in one step.",
                "下载后双击 .mobileconfig 描述文件（macOS 打开“系统设置 → 描述文件”安装），一步完成 CA 信任、客户端证书与有线 802.1X 配置。"
            ),
            dl_apple = t(
                "Download Apple profile (.mobileconfig)",
                "下载苹果一键描述文件 (.mobileconfig)"
            ),
            win_title = t(
                "Windows / Android / Linux Desktop",
                "Windows / Android / 通用系统"
            ),
            win_note = t(
                "Double-click the .p12 file and enter the password above to import your certificate and CA chain into the system store.",
                "下载后双击 .p12 文件，输入上方密码即可一键导入系统证书库。"
            ),
            dl_p12 = t(
                "Download certificate bundle (.p12)",
                "下载通用证书包 (.p12)"
            ),
            linux_title = t(
                "Linux / Advanced: download individual PEM files",
                "Linux / 高级用户：分别下载 PEM 证书、私钥与 wpa_supplicant.conf"
            ),
        ),
        preferences,
        false,
    )
}

pub(super) fn error(status: u16, title: &str, message: &str, preferences: Preferences) -> String {
    error_with_back(status, title, message, preferences, None)
}

pub(super) fn error_with_back(
    status: u16,
    title: &str,
    message: &str,
    preferences: Preferences,
    back: Option<&BackTarget>,
) -> String {
    let locale = preferences.locale;
    let (page, href) = back.map_or_else(
        || (Page::Overview, Page::Overview.path().to_owned()),
        |target| (target.page, target.href()),
    );
    standalone(
        locale.text(title),
        &format!(
            r#"<p class="rx-muted">HTTP {status}</p>
<p>{}</p>
<div class="rx-actions">{}</div>"#,
            escape(locale.text(message)),
            pages::back_link(page, &href, locale),
        ),
        preferences,
        false,
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn escapes_text_and_quoted_attributes() {
        assert_eq!(super::escape("<&\"'é>"), "&lt;&amp;&quot;&#39;é&gt;");
        assert_eq!(
            super::csrf_field("\" autofocus"),
            r#"<input type="hidden" name="csrf" value="&quot; autofocus">"#,
        );
    }

    #[test]
    fn rendered_preferences_apply_before_styles_load() {
        let page = super::login(
            "test",
            None,
            super::Preferences {
                locale: super::Locale::Zh,
                theme: super::Theme::Dark,
            },
        );
        assert!(page.contains(r#"<html lang="zh-CN" data-theme="dark">"#));
        assert!(page.contains("操作员访问令牌"));
        assert!(page.contains(r#"<option value="dark" selected>深色</option>"#));
        assert!(page.contains(r#"href="/console/assets/favicon.svg""#));
        assert!(page.contains(r#"href="/console/assets/site.webmanifest""#));
        assert!(page.contains(r#"src="/console/assets/logo.svg""#));
    }
}
