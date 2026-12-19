use super::*;
use crate::console::ui::passkey_status_attributes;
use radix_store::{OperatorAccount, OperatorPasskey};

const ROLES: &[(&str, &str)] = &[("viewer", "Viewer"), ("admin", "Admin")];

pub(super) fn operators(accounts: &[OperatorAccount], context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
    let entries = accounts
        .iter()
        .map(|account| operator(account, context))
        .collect::<String>();
    let list = if entries.is_empty() {
        format!(
            r#"<p class="rx-empty">{}</p>"#,
            locale.text("No operator accounts are available.")
        )
    } else {
        format!(r#"<div class="rx-stack">{entries}</div>"#)
    };
    let create = format!(
        r#"<form class="rx-stack" action="/console/operators/create" method="post" data-console-submit-once>
  {csrf}
  <label class="rx-field"><span>{username}</span><input class="rx-input" name="username" autocomplete="off" autocapitalize="none" spellcheck="false" maxlength="64" required></label>
  {role}
  {new_password}
  {confirmation}
  <div class="rx-actions"><button class="rx-button rx-primary" type="submit">{submit}</button></div>
</form>"#,
        csrf = context.csrf(),
        username = locale.text("Username"),
        role = select(locale, "role", "Role", "viewer", ROLES),
        new_password = new_password_field(locale, "password", "Temporary password"),
        confirmation = new_password_field(locale, "password_confirm", "Confirm password"),
        submit = locale.text("Create operator"),
    );
    format!(
        "<div class=\"rx-grid rx-grid-start\">{}{}</div>",
        panel(
            locale,
            "Operator accounts",
            "Review accounts before changing access. Access changes end existing sessions.",
            &list,
        ),
        panel(
            locale,
            "Create operator",
            "The operator changes the temporary password on first sign-in.",
            &create,
        )
    )
}

fn operator(account: &OperatorAccount, context: &Context<'_>) -> String {
    let locale = context.preferences.locale;
    let role_name = match account.role.as_str() {
        "admin" => "Admin",
        _ => "Viewer",
    };
    let state = if account.enabled {
        locale.badge("Enabled", Tone::Good)
    } else {
        locale.badge("Disabled", Tone::Warn)
    };
    let password_state = if account.must_change_password {
        locale.badge("Password change required", Tone::Warn)
    } else {
        String::new()
    };
    let username = code(&account.username);
    let role_badge = locale.badge(role_name, Tone::Info);
    if account.id == context.actor.id {
        return format!(
            r#"<div class="rx-operator-summary">{username}<div class="rx-actions">{state}{role_badge}{password_state}<span class="rx-muted">{}</span></div></div>"#,
            locale.text("Your account"),
        );
    }
    let csrf = context.csrf();
    let id = hidden("operator", &account.id);
    let revision = hidden("revision", &account.revision.to_string());
    let role = select(locale, "role", "Role", account.role.as_str(), ROLES);
    let enabled = select(
        locale,
        "enabled",
        "Account status",
        if account.enabled { "true" } else { "false" },
        &[("true", "Enabled"), ("false", "Disabled")],
    );
    format!(
        r#"<details class="rx-operator">
  <summary><span class="rx-operator-summary">{username}<span class="rx-actions">{state}{role_badge}{password_state}</span></span></summary>
  <div class="rx-stack rx-operator-body">
    <form class="rx-stack" action="/console/operators/access" method="post" data-console-submit-once>
      {csrf}{id}{revision}<div class="rx-actions">{role}{enabled}</div>
      <div class="rx-actions"><button class="rx-button rx-primary" type="submit">{save_access}</button></div>
    </form>
    <details class="rx-password-reset">
      <summary>{reset_label}</summary>
      <form class="rx-stack" action="/console/operators/reset" method="post" data-console-submit-once>
        {csrf}{id}{revision}<p class="rx-muted">{reset_note}</p>
        {password}{confirmation}
        <div class="rx-actions"><button class="rx-button" type="submit">{reset_label}</button></div>
      </form>
    </details>
  </div>
</details>"#,
        save_access = locale.text("Save access"),
        reset_label = locale.text("Reset password"),
        reset_note =
            locale.text("A password reset ends existing sessions and removes registered passkeys."),
        password = new_password_field(locale, "password", "Temporary password"),
        confirmation = new_password_field(locale, "password_confirm", "Confirm password"),
    )
}

pub(super) fn account(
    account: &OperatorAccount,
    passkeys: &[OperatorPasskey],
    passkeys_enabled: bool,
    context: &Context<'_>,
) -> String {
    let locale = context.preferences.locale;
    let csrf = context.csrf();
    let notice = if account.must_change_password {
        format!(
            r#"<p class="rx-notice" role="alert">{}</p>"#,
            locale.text("Change the temporary password to continue to the console.")
        )
    } else {
        String::new()
    };
    let change = format!(
        r#"{notice}
<form class="rx-stack" action="/console/account/password" method="post" data-console-submit-once>
  {csrf}{current}{password}{confirmation}
  <div class="rx-actions"><button class="rx-button rx-primary" type="submit">{submit}</button></div>
</form>"#,
        current = current_password_field(locale, "current_password"),
        password = new_password_field(locale, "password", "New password"),
        confirmation = new_password_field(locale, "password_confirm", "Confirm password"),
        submit = locale.text("Save password"),
    );
    let password_panel = panel(
        locale,
        "Change password",
        "Use at least 15 characters.",
        &change,
    );
    if account.must_change_password {
        return password_panel;
    }

    let registration = if passkeys_enabled {
        format!(
            r#"<form class="rx-stack" method="post" action="/console/passkeys/register/begin" data-passkey-register {attributes}>
  {csrf}
  <label class="rx-field"><span>{name}</span><input class="rx-input" name="label" maxlength="64" required></label>
  {password}
  <div class="rx-actions"><button class="rx-button rx-primary" type="submit">{submit}</button></div>
  <p class="rx-muted" data-passkey-status role="status"></p>
</form>"#,
            attributes = passkey_status_attributes(locale),
            name = locale.text("Passkey name"),
            password = current_password_field(locale, "password"),
            submit = locale.text("Add passkey"),
        )
    } else {
        format!(
            r#"<p class="rx-muted">{}</p>"#,
            locale.text("Passkey sign-in is disabled for this console.")
        )
    };
    let rows = passkeys.iter().map(|passkey| passkey_row(passkey, context));
    let credentials = table(
        locale,
        &["Passkey name", "Created (UTC)", "Action"],
        rows,
        "No passkeys registered.",
    );
    let passkey_panel = panel(
        locale,
        "Passkeys",
        "Use your device screen lock or a security key to sign in. Confirm your password to add or remove a passkey.",
        &format!(r#"<div class="rx-stack">{registration}{credentials}</div>"#),
    );
    format!(r#"<div class="rx-grid rx-grid-start">{password_panel}{passkey_panel}</div>"#)
}

fn passkey_row(passkey: &OperatorPasskey, context: &Context<'_>) -> Vec<String> {
    let locale = context.preferences.locale;
    let mut credential = String::with_capacity(passkey.id.len() * 2);
    for byte in &passkey.id {
        let _ = write!(credential, "{byte:02x}");
    }
    let credential = hidden("credential", &credential);
    let remove = format!(
        r#"<details class="rx-password-reset">
  <summary>{remove}</summary>
  <form class="rx-stack" action="/console/account/passkeys/remove" method="post" data-console-submit-once>
  {csrf}{credential}{password}
  <button class="rx-button rx-danger" type="submit">{remove}</button>
  </form>
</details>"#,
        remove = locale.text("Remove passkey"),
        csrf = context.csrf(),
        password = current_password_field(locale, "current_password"),
    );
    vec![
        escape(&passkey.label),
        timestamp(locale, passkey.created_at),
        remove,
    ]
}

fn current_password_field(locale: Locale, name: &'static str) -> String {
    format!(
        r#"<label class="rx-field"><span>{}</span><input class="rx-input" name="{name}" type="password" autocomplete="current-password" maxlength="128" required></label>"#,
        locale.text("Current password")
    )
}

fn new_password_field(locale: Locale, name: &'static str, label: &'static str) -> String {
    format!(
        r#"<label class="rx-field"><span>{}</span><input class="rx-input" name="{name}" type="password" autocomplete="new-password" minlength="15" maxlength="128" required></label>"#,
        locale.text(label)
    )
}
