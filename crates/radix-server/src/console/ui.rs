//! Shared HTML layout and form primitives for the local operator console.

use super::Page;
use std::fmt::Write as _;

pub(super) const CSS: &[u8] = include_bytes!("../../assets/console/console.css");
pub(super) const JS: &[u8] = include_bytes!("../../assets/console/console.js");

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
    pub role: &'a str,
    pub csrf: &'a str,
}

#[derive(Clone, Copy)]
pub(super) enum Tone {
    Good,
    Warn,
    Bad,
    Neutral,
    Info,
}

/// Escape HTML text and values in quoted attributes. URL values also need a
/// trusted scheme and path. The layout takes its navigation URLs from `Page`.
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

fn document(title: &str, body: &str) -> String {
    let title = escape(title);
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · Radix</title>
<link rel="stylesheet" href="/console/assets/console.css">
<script src="/console/assets/console.js" defer></script>
</head>
<body id="radix-console">{body}</body>
</html>"#,
    )
}

fn navigation(active: Page) -> String {
    let mut markup = String::from(r#"<nav class="rx-nav" aria-label="Console pages">"#);
    for (group, pages) in [
        ("Workspace", WORKSPACE),
        ("Access control", ACCESS_CONTROL),
        ("Operations", OPERATIONS),
    ] {
        write!(
            markup,
            r#"<div class="rx-navgroup"><span class="rx-nav-label">{group}</span>"#
        )
        .expect("writing navigation to a String");
        for &(page, glyph) in pages {
            let current = if page == active {
                r#" aria-current="page""#
            } else {
                ""
            };
            write!(
                markup,
                r#"<a href="{}"{current}><span class="rx-glyph" aria-hidden="true">{glyph}</span>{}</a>"#,
                page.path(),
                page.label(),
            )
            .expect("writing navigation to a String");
        }
        markup.push_str("</div>");
    }
    markup.push_str("</nav>");
    markup
}

/// `body` is console markup assembled by a page renderer from escaped values.
pub(super) fn layout(
    page: Page,
    actor: Actor<'_>,
    title: &str,
    description: &str,
    body: &str,
) -> String {
    let nav = navigation(page);
    let breadcrumb = page.label();
    let escaped_title = escape(title);
    let description = if description.is_empty() {
        String::new()
    } else {
        format!("<p>{}</p>", escape(description))
    };
    let operator = escape(actor.id);
    let role = match actor.role {
        "admin" => badge("Admin", Tone::Info),
        "viewer" => badge("Viewer", Tone::Neutral),
        role => badge(role, Tone::Neutral),
    };
    let csrf = csrf_field(actor.csrf);
    document(
        title,
        &format!(
            r##"<a href="#rx-main" class="rx-skip">Skip to content</a>
<div class="rx-shell">
  <aside class="rx-sidebar" aria-label="Console navigation">
    <a class="rx-brand" href="/console/"><span class="rx-mark" aria-hidden="true"></span><strong>Radix</strong></a>
    {nav}
    <p class="rx-sidefoot">Local management console</p>
  </aside>
  <header class="rx-top">
    <div class="rx-top-start">
      <details class="rx-mobile-nav"><summary class="rx-button">Menu</summary>{nav}</details>
      <div class="rx-location"><span class="rx-mobile-brand">Radix</span><span class="rx-desktop-location">Console</span><span aria-hidden="true">/</span><strong>{breadcrumb}</strong></div>
    </div>
    <div class="rx-session">
      <div class="rx-account"><code>{operator}</code>{role}</div>
      <form action="/console/logout" method="post" data-console-submit-once>{csrf}<button type="submit" class="rx-button rx-quiet">Sign out</button></form>
    </div>
  </header>
  <main class="rx-main" id="rx-main">
    <header class="rx-pagehead"><div><h1>{escaped_title}</h1>{description}</div></header>
    {body}
  </main>
</div>"##,
        ),
    )
}

fn standalone(title: &str, body: &str) -> String {
    document(
        title,
        &format!(
            r#"<main class="rx-standalone">
  <section class="rx-panel rx-entry rx-stack" aria-labelledby="rx-entry-title">
    <a class="rx-brand" href="/console/"><span class="rx-mark" aria-hidden="true"></span><strong>Radix</strong></a>
    <h1 id="rx-entry-title">{}</h1>
    {body}
  </section>
</main>"#,
            escape(title),
        ),
    )
}

pub(super) fn login(csrf: &str, error: Option<&str>) -> String {
    let feedback = error.map_or_else(String::new, |message| {
        format!(
            r#"<p class="rx-notice rx-bad" role="alert">{}</p>"#,
            escape(message)
        )
    });
    let csrf = csrf_field(csrf);
    standalone(
        "Sign in",
        &format!(
            r#"<p class="rx-muted">Enter the access token issued for your local operator account.</p>
{feedback}
<form class="rx-stack" action="/console/login" method="post" data-console-submit-once>
  {csrf}
  <label class="rx-field"><span>Operator access token</span>
    <input class="rx-input rx-code" name="token" type="password" minlength="64" maxlength="64" pattern="[0-9A-Fa-f]{{64}}" autocomplete="off" autocapitalize="none" spellcheck="false" required>
  </label>
  <div class="rx-actions"><button class="rx-button rx-primary" type="submit">Sign in</button></div>
</form>"#,
        ),
    )
}

pub(super) fn error(status: u16, title: &str, message: &str) -> String {
    standalone(
        title,
        &format!(
            r#"<p class="rx-muted">HTTP {status}</p>
<p>{}</p>
<div class="rx-actions"><a class="rx-button" href="/console/">Return to overview</a></div>"#,
            escape(message),
        ),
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
}
