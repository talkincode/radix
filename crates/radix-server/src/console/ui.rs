//! Shared HTML layout and form primitives for the local operator console.

use super::{BackTarget, Page, pages};
use radix_store::{OperatorAccess, OperatorLevel};
use std::fmt::Write as _;

mod i18n;

pub(super) const CSS: &[u8] = include_bytes!("../../assets/console/console.css");
pub(super) const JS: &[u8] = include_bytes!("../../assets/console/console.js");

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

const WORKSPACE: &[(Page, &str)] = &[
    (Page::Overview, "⊞"),
    (Page::Devices, "▱"),
    (Page::Sessions, "≋"),
    (Page::Network, "⌘"),
];
const ACCESS_CONTROL: &[(Page, &str)] = &[
    (Page::Credentials, "♧"),
    (Page::Policies, "☷"),
    (Page::Enforcement, "◇"),
];
const OPERATIONS: &[(Page, &str)] = &[
    (Page::Diagnostics, "⌕"),
    (Page::Audit, "▤"),
    (Page::System, "⚙"),
];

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
        r#"<!doctype html>
<html lang="{lang}" data-theme="{theme}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · Radix</title>
<link rel="stylesheet" href="/console/assets/console.css">
<script src="/console/assets/console.js" defer></script>
{passkey_script}
</head>
<body id="radix-console">{body}</body>
</html>"#,
    )
}

fn navigation(active: Page, locale: Locale, chrome: Chrome, access: OperatorAccess) -> String {
    let mut markup = format!(
        r#"<nav class="rx-nav" aria-label="{}">"#,
        locale.text("Console pages")
    );
    if !chrome.restricted {
        for (group, pages) in [
            ("Workspace", WORKSPACE),
            ("Access control", ACCESS_CONTROL),
            ("Operations", OPERATIONS),
        ] {
            nav_group(&mut markup, active, locale, group, pages, access);
        }
    }
    if chrome.managed_accounts {
        let pages = [(Page::Account, "◉"), (Page::Operators, "◎")];
        nav_group(
            &mut markup,
            active,
            locale,
            "Operators",
            &pages[..if chrome.restricted { 1 } else { 2 }],
            access,
        );
    }
    markup.push_str("</nav>");
    markup
}

fn nav_group(
    markup: &mut String,
    active: Page,
    locale: Locale,
    name: &str,
    pages: &[(Page, &str)],
    access: OperatorAccess,
) {
    let _ = write!(
        markup,
        r#"<div class="rx-navgroup"><span class="rx-nav-label">{}</span>"#,
        locale.text(name)
    );
    for &(page, glyph) in pages.iter().filter(|(page, _)| page.allows(access)) {
        let current = if page == active {
            r#" aria-current="page""#
        } else {
            ""
        };
        let _ = write!(
            markup,
            r#"<a href="{}"{current}><span class="rx-glyph" aria-hidden="true">{glyph}</span>{}</a>"#,
            page.path(),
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
  <summary class="rx-button rx-quiet">{preferences_label}</summary>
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

/// `body` is markup assembled by a page renderer from escaped values.
pub(super) fn layout(
    page: Page,
    actor: Actor<'_>,
    title: &str,
    description: &str,
    body: &str,
    chrome: Chrome,
) -> String {
    let locale = chrome.preferences.locale;
    let nav = navigation(page, locale, chrome, actor.access);
    let breadcrumb = locale.text(page.label());
    let escaped_title = escape(title);
    let description = if description.is_empty() {
        String::new()
    } else {
        format!("<p>{}</p>", escape(description))
    };
    let operator = escape(actor.display_name.unwrap_or(actor.id));
    let level = actor.access.level();
    let role = locale.badge(
        level_label(level),
        if level == OperatorLevel::Viewer {
            Tone::Neutral
        } else {
            Tone::Info
        },
    );
    let csrf = csrf_field(actor.csrf);
    let preferences = preferences_form(chrome.preferences, page.path());
    document(
        title,
        &format!(
            r##"<a href="#rx-main" class="rx-skip">{skip}</a>
<div class="rx-shell">
  <aside class="rx-sidebar" aria-label="{navigation}">
    <a class="rx-brand" href="/console/"><span class="rx-mark" aria-hidden="true"></span><strong>Radix</strong></a>
    {nav}
    <p class="rx-sidefoot">{console_footer}</p>
  </aside>
  <header class="rx-top">
    <div class="rx-top-start">
      <details class="rx-mobile-nav"><summary class="rx-button">{menu}</summary>{nav}</details>
      <div class="rx-location"><span class="rx-mobile-brand">Radix</span><span class="rx-desktop-location">{console}</span><span aria-hidden="true">/</span><strong>{breadcrumb}</strong></div>
    </div>
    <div class="rx-session">
      <div class="rx-account"><code>{operator}</code>{role}</div>
      {preferences}
      <form action="/console/logout" method="post" data-console-submit-once>{csrf}<button type="submit" class="rx-button rx-quiet">{logout}</button></form>
    </div>
  </header>
  <main class="rx-main" id="rx-main">
    <header class="rx-pagehead"><div><h1>{escaped_title}</h1>{description}</div></header>
    {body}
  </main>
</div>"##,
            skip = locale.text("Skip to content"),
            navigation = locale.text("Console navigation"),
            console_footer = locale.text("Local management console"),
            menu = locale.text("Menu"),
            console = locale.text("Console"),
            logout = locale.text("Sign out"),
        ),
        chrome.preferences,
        chrome.passkeys,
    )
}

fn standalone(title: &str, body: &str, preferences: Preferences, passkeys: bool) -> String {
    let choices = preferences_form(preferences, "/console/login");
    document(
        title,
        &format!(
            r#"<main class="rx-standalone">
  <section class="rx-panel rx-entry rx-stack" aria-labelledby="rx-entry-title">
    <div class="rx-entry-top"><a class="rx-brand" href="/console/"><span class="rx-mark" aria-hidden="true"></span><strong>Radix</strong></a>{choices}</div>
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
</form>"#,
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
  {status}
</form>"#,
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
    }
}
