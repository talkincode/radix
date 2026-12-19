//! Browser accounts on the separate operator HTTPS listener.
use super::{
    Console, Error, HOME, LOGIN, Page, Resources, Result,
    http::{Fields, OperatorRoute, PasskeyRoute, Response},
    passkeys::{self, Account, Assertion, Binding, Passkeys},
    passwords::{Passwords, valid_password},
    sessions::{Identity, Proof, hex},
    ui::{self, Preferences},
};
use crate::{
    config::{ConsoleConfig, hex32},
    https,
};
use radix_store::{
    OperatorAccess, OperatorAccount, OperatorCapability, OperatorLevel, PasskeyUpdate, Store,
    normalize_operator_username,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tokio::{sync::oneshot, time::timeout};
use zeroize::Zeroizing;

pub(super) struct Managed {
    passwords: Passwords,
    pub(super) passkeys: Option<Passkeys>,
}

impl Managed {
    pub(super) fn new(settings: &ConsoleConfig) -> std::result::Result<Self, &'static str> {
        Ok(Self {
            passwords: Passwords::new()?,
            passkeys: settings
                .rp_id
                .as_deref()
                .map(|rp| {
                    Passkeys::new(rp, &settings.origins[0])
                        .map_err(|_| "invalid console Passkey origin or RP ID")
                })
                .transpose()?,
        })
    }
}

enum Write {
    PasswordLogin {
        id: String,
        revision: i64,
    },
    PasskeyLogin(Assertion),
    Create {
        username: String,
        hash: String,
        handle: [u8; 16],
        access: OperatorAccess,
    },
    Access {
        id: String,
        revision: i64,
        access: OperatorAccess,
        enabled: bool,
    },
    Reset {
        id: String,
        revision: i64,
        hash: String,
    },
    ChangePassword(String),
    Register(passkeys::Registration),
    Remove(Vec<u8>),
}

pub(crate) struct Job {
    console: Arc<Console>,
    proof: Proof,
    transport: Arc<https::Transport>,
    operation: Write,
    reply: oneshot::Sender<Result<OperatorAccount>>,
}

impl Job {
    pub(crate) fn process(self, db: &mut Store) {
        if !self.reply.is_closed() {
            let result = self.apply(db);
            let _ = self.reply.send(result);
        }
    }

    fn apply(&self, db: &mut Store) -> Result<OperatorAccount> {
        self.transport.server.check().map_err(|_| Error::Storage)?;
        match &self.operation {
            Write::PasswordLogin { id, revision } => {
                if !self.console.sessions().pending_login(&self.proof) {
                    return Err(Error::Forbidden);
                }
                Ok(db.confirm_operator_login(id, *revision, None)?)
            }
            Write::PasskeyLogin(assertion) => {
                if !self.console.sessions().pending_login(&self.proof) {
                    return Err(Error::Forbidden);
                }
                let update = PasskeyUpdate {
                    id: &assertion.credential_id,
                    previous: &assertion.original_public_key,
                    material: &assertion.updated_public_key,
                };
                Ok(db.confirm_operator_login(
                    &assertion.account.id,
                    assertion.account.revision,
                    Some(update),
                )?)
            }
            operation => {
                let (identity, _) = self.console.identity(&self.proof)?;
                if !identity.managed() {
                    return Err(Error::Forbidden);
                }
                let auth = identity.auth();
                Ok(match operation {
                    Write::Create {
                        username,
                        hash,
                        handle,
                        access,
                    } => db.create_operator_with_access(auth, username, hash, *handle, *access)?,
                    Write::Access {
                        id,
                        revision,
                        access,
                        enabled,
                    } => db.set_operator_access_profile(auth, id, *revision, *access, *enabled)?,
                    Write::Reset { id, revision, hash } => {
                        db.reset_operator_password(auth, id, *revision, hash)?
                    }
                    Write::ChangePassword(hash) => db.change_operator_password(auth, hash)?,
                    Write::Register(registration) => {
                        let account = db.operator_account(auth)?;
                        if account.id != registration.account.id
                            || account.revision != registration.account.revision
                        {
                            return Err(Error::Forbidden);
                        }
                        db.add_operator_passkey(
                            auth,
                            &registration.credential_id,
                            &registration.label,
                            &registration.public_key,
                        )?
                    }
                    Write::Remove(id) => db.remove_operator_passkey(auth, id)?,
                    Write::PasswordLogin { .. } | Write::PasskeyLogin(_) => {
                        unreachable!("sign-in handled above")
                    }
                })
            }
        }
    }
}

impl Console {
    async fn write_operator(
        self: &Arc<Self>,
        resources: &Resources,
        proof: &Proof,
        operation: Write,
    ) -> Result<OperatorAccount> {
        let (reply, result) = oneshot::channel();
        resources
            .writer
            .try_send(https::Job::Operator(Job {
                console: self.clone(),
                proof: proof.clone(),
                operation,
                reply,
                transport: resources.transport.clone(),
            }))
            .map_err(|_| Error::Storage)?;
        timeout(https::LIMIT, result)
            .await
            .map_err(|_| Error::Storage)?
            .map_err(|_| Error::Storage)?
    }

    pub(super) async fn login_managed(
        self: &Arc<Self>,
        proof: &Proof,
        form: Fields,
        resources: &Resources,
        preferences: Preferences,
    ) -> Result<Response> {
        let managed = self.managed.as_ref().ok_or(Error::Missing)?;
        if !form.only(&["csrf", "username", "password"]) || !self.sessions().pending_login(proof) {
            return Err(Error::Forbidden);
        }
        let handle = form.get("username").and_then(normalize_operator_username);
        let password = form.get("password").ok_or(Error::Invalid)?;
        managed
            .passwords
            .charge(proof.peer.remote, handle.as_deref().unwrap_or(""))?;
        let credentials = self
            .read(resources, move |db| match handle {
                Some(name) => Ok(db.operator_login(&name)?),
                None => Ok(None),
            })
            .await?;
        let stored = credentials
            .as_ref()
            .map(|entry| entry.password_hash.clone());
        let valid = managed
            .passwords
            .verify(Zeroizing::new(password.to_owned()), stored)
            .await?;
        let Some(login) = credentials.filter(|entry| valid && entry.account.enabled) else {
            return Ok(Response::html(
                403,
                ui::managed_login(
                    form.get("csrf").ok_or(Error::Forbidden)?,
                    Some("That username or credential could not sign in."),
                    preferences,
                    managed.passkeys.is_some(),
                ),
            ));
        };
        let account = self
            .write_operator(
                resources,
                proof,
                Write::PasswordLogin {
                    id: login.account.id,
                    revision: login.account.revision,
                },
            )
            .await?;
        let next = if account.must_change_password {
            Page::Account.path()
        } else {
            HOME
        };
        let id = self
            .sessions()
            .authenticate(proof, Identity::browser(account))
            .ok_or(Error::Forbidden)?;
        Ok(Response::redirect(next).cookie(&proof.peer.host, &hex(&id), None))
    }

    pub(super) async fn operator_action(
        self: &Arc<Self>,
        route: OperatorRoute,
        proof: &Proof,
        account: OperatorAccount,
        form: Fields,
        resources: &Resources,
    ) -> Result<Response> {
        let managed = self.managed.as_ref().ok_or(Error::Missing)?;
        if matches!(
            route,
            OperatorRoute::Create | OperatorRoute::Access | OperatorRoute::Reset
        ) && account.access.level() != OperatorLevel::Admin
        {
            return Err(Error::Forbidden);
        }
        let operation = match route {
            OperatorRoute::Create => {
                let access =
                    access_profile(&form, &["csrf", "username", "password", "password_confirm"])?;
                let username = normalize_operator_username(required(&form, "username")?)
                    .ok_or(Error::Invalid)?;
                let hash = managed
                    .passwords
                    .hash(new_password(&form, &username)?)
                    .await?;
                let mut handle = [0; 16];
                getrandom::fill(&mut handle).map_err(|_| Error::Storage)?;
                Write::Create {
                    username,
                    hash,
                    handle,
                    access,
                }
            }
            OperatorRoute::Access => {
                let access = access_profile(&form, &["csrf", "operator", "revision", "enabled"])?;
                let (id, revision) = target(&form)?;
                let enabled = match required(&form, "enabled")? {
                    "true" => true,
                    "false" => false,
                    _ => return Err(Error::Invalid),
                };
                Write::Access {
                    id,
                    revision,
                    access,
                    enabled,
                }
            }
            OperatorRoute::Reset => {
                fields(
                    &form,
                    &[
                        "csrf",
                        "operator",
                        "revision",
                        "password",
                        "password_confirm",
                    ],
                )?;
                let (id, revision) = target(&form)?;
                let (identity, _) = self.identity(proof)?;
                let target_id = id.clone();
                let username = self
                    .read(resources, move |db| {
                        Ok(db
                            .operator_reset_target(identity.auth(), &target_id, revision)?
                            .username)
                    })
                    .await?;
                let hash = managed
                    .passwords
                    .hash(new_password(&form, &username)?)
                    .await?;
                Write::Reset { id, revision, hash }
            }
            OperatorRoute::Password => {
                fields(
                    &form,
                    &["csrf", "current_password", "password", "password_confirm"],
                )?;
                let next = new_password(&form, &account.username)?;
                let current = required(&form, "current_password")?;
                if current == next.as_str() {
                    return Err(Error::Invalid);
                }
                self.confirm_password(proof, &account, current, resources)
                    .await?;
                Write::ChangePassword(managed.passwords.hash(next).await?)
            }
            OperatorRoute::RemovePasskey => {
                fields(&form, &["csrf", "current_password", "credential"])?;
                let id = credential_id(required(&form, "credential")?)?;
                self.confirm_password(
                    proof,
                    &account,
                    required(&form, "current_password")?,
                    resources,
                )
                .await?;
                Write::Remove(id)
            }
        };
        self.write_operator(resources, proof, operation).await?;
        match route {
            OperatorRoute::Password | OperatorRoute::RemovePasskey => {
                self.sessions().forget(proof);
                Ok(Response::redirect(LOGIN).cookie(&proof.peer.host, "", Some(0)))
            }
            _ => Ok(Response::redirect(Page::Operators.path())),
        }
    }

    async fn confirm_password(
        &self,
        proof: &Proof,
        account: &OperatorAccount,
        password: &str,
        resources: &Resources,
    ) -> Result<()> {
        let managed = self.managed.as_ref().ok_or(Error::Missing)?;
        managed
            .passwords
            .charge(proof.peer.remote, &account.username)?;
        let username = account.username.clone();
        let credentials = self
            .read(resources, move |db| Ok(db.operator_login(&username)?))
            .await?;
        let stored = credentials
            .as_ref()
            .map(|entry| entry.password_hash.clone());
        let valid = managed
            .passwords
            .verify(Zeroizing::new(password.to_owned()), stored)
            .await?;
        if valid
            && credentials.is_some_and(|entry| {
                entry.account.id == account.id
                    && entry.account.revision == account.revision
                    && entry.account.enabled
            })
        {
            Ok(())
        } else {
            Err(Error::Forbidden)
        }
    }

    pub(super) async fn passkey_action(
        self: &Arc<Self>,
        route: PasskeyRoute,
        proof: &Proof,
        body: &[u8],
        resources: &Resources,
    ) -> Result<Response> {
        let managed = self.managed.as_ref().ok_or(Error::Missing)?;
        let passkeys = managed.passkeys.as_ref().ok_or(Error::Missing)?;
        let binding = Binding {
            session: proof.id,
            origin: format!("https://{}", proof.peer.host),
        };
        match route {
            PasskeyRoute::LoginBegin => {
                let fields: LoginBegin = parse(body)?;
                self.check_passkey_csrf(proof, &fields.csrf)?;
                if !self.sessions().pending_login(proof) {
                    return Err(Error::Forbidden);
                }
                let name = normalize_operator_username(&fields.username).unwrap_or_default();
                managed.passwords.charge(proof.peer.remote, &name)?;
                let lookup = name.clone();
                let (account, known) = self
                    .read(resources, move |db| {
                        let login = if lookup.is_empty() {
                            None
                        } else {
                            db.operator_login(&lookup)?
                        };
                        let Some(account) = login
                            .map(|record| record.account)
                            .filter(|account| account.enabled && !account.must_change_password)
                        else {
                            return Ok((None, Vec::new()));
                        };
                        let keys = db
                            .operator_passkeys(&account.id)?
                            .into_iter()
                            .map(|entry| entry.material)
                            .collect();
                        Ok((Some(passkey_account(&account)), keys))
                    })
                    .await?;
                Ok(Response::json(
                    200,
                    &passkeys.start_authentication(binding, &name, account, &known)?,
                ))
            }
            PasskeyRoute::LoginFinish => {
                let fields: LoginFinish = parse(body)?;
                self.check_passkey_csrf(proof, &fields.csrf)?;
                if !self.sessions().pending_login(proof) {
                    return Err(Error::Forbidden);
                }
                let assertion = passkeys.finish_authentication(
                    &binding,
                    &fields.challenge_id,
                    fields.credential,
                )?;
                let account = self
                    .write_operator(resources, proof, Write::PasskeyLogin(assertion))
                    .await?;
                let id = self
                    .sessions()
                    .authenticate(proof, Identity::browser(account))
                    .ok_or(Error::Forbidden)?;
                Ok(Response::json(200, &json!({})).cookie(&proof.peer.host, &hex(&id), None))
            }
            PasskeyRoute::RegisterBegin => {
                let fields: RegisterBegin = parse(body)?;
                self.check_passkey_csrf(proof, &fields.csrf)?;
                let (identity, _) = self.identity(proof)?;
                let account = self
                    .read(resources, move |db| {
                        Ok(db.operator_account(identity.auth())?)
                    })
                    .await?;
                if account.must_change_password {
                    return Err(Error::Forbidden);
                }
                self.confirm_password(proof, &account, &fields.password, resources)
                    .await?;
                let id = account.id.clone();
                let keys = self
                    .read(resources, move |db| {
                        Ok(db
                            .operator_passkeys(&id)?
                            .into_iter()
                            .map(|entry| entry.id)
                            .collect::<Vec<_>>())
                    })
                    .await?;
                Ok(Response::json(
                    200,
                    &passkeys.start_registration(
                        binding,
                        passkey_account(&account),
                        &account.username,
                        &fields.label,
                        &keys,
                    )?,
                ))
            }
            PasskeyRoute::RegisterFinish => {
                let fields: RegisterFinish = parse(body)?;
                self.check_passkey_csrf(proof, &fields.csrf)?;
                let registration = passkeys.finish_registration(
                    &binding,
                    &fields.challenge_id,
                    fields.credential,
                )?;
                self.write_operator(resources, proof, Write::Register(registration))
                    .await?;
                self.sessions().forget(proof);
                Ok(Response::json(200, &json!({})).cookie(&proof.peer.host, "", Some(0)))
            }
        }
    }

    fn check_passkey_csrf(&self, proof: &Proof, value: &str) -> Result<()> {
        if hex32(value.as_bytes()).is_some_and(|value| self.sessions().csrf(proof, &value)) {
            Ok(())
        } else {
            Err(Error::Forbidden)
        }
    }
}

fn passkey_account(account: &OperatorAccount) -> Account {
    Account {
        id: account.id.clone(),
        revision: account.revision,
        handle: account.user_handle,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginBegin {
    csrf: String,
    username: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginFinish {
    csrf: String,
    challenge_id: String,
    credential: passkeys::PublicKeyCredential,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterBegin {
    csrf: String,
    label: String,
    password: Zeroizing<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterFinish {
    csrf: String,
    challenge_id: String,
    credential: passkeys::RegisterPublicKeyCredential,
}

fn parse<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T> {
    serde_json::from_slice(body).map_err(|_| Error::Invalid)
}

impl From<passkeys::Error> for Error {
    fn from(error: passkeys::Error) -> Self {
        match error {
            passkeys::Error::Invalid => Self::Invalid,
            passkeys::Error::Limited => Self::Limited,
            passkeys::Error::Rejected => Self::Forbidden,
            passkeys::Error::Configuration | passkeys::Error::Unavailable => Self::Storage,
        }
    }
}

fn fields(form: &Fields, allowed: &[&str]) -> Result<()> {
    if form.only(allowed) {
        Ok(())
    } else {
        Err(Error::Invalid)
    }
}

fn required<'a>(form: &'a Fields, name: &str) -> Result<&'a str> {
    form.get(name).ok_or(Error::Invalid)
}

fn access_profile(form: &Fields, required_fields: &[&str]) -> Result<OperatorAccess> {
    const GRANTS: [(&str, OperatorCapability); 5] = [
        ("cap_diagnostics", OperatorCapability::Diagnostics),
        ("cap_audit", OperatorCapability::Audit),
        ("cap_change_policy", OperatorCapability::ChangePolicy),
        ("cap_issue_invitation", OperatorCapability::IssueInvitation),
        ("cap_revoke_device", OperatorCapability::RevokeDevice),
    ];
    let allowed = required_fields
        .iter()
        .copied()
        .chain(["role", "access_profile"])
        .chain(GRANTS.map(|(name, _)| name))
        .collect::<Vec<_>>();
    fields(form, &allowed)?;
    let level = OperatorLevel::parse(required(form, "role")?).ok_or(Error::Invalid)?;
    let mut selected = Vec::new();
    for (name, capability) in GRANTS {
        match form.get(name) {
            Some("on") => selected.push(capability),
            Some(_) => return Err(Error::Invalid),
            None => {}
        }
    }
    match form.get("access_profile") {
        Some("custom") => Ok(OperatorAccess::new(level, &selected)?),
        None if selected.is_empty() => Ok(OperatorAccess::standard(level)),
        _ => Err(Error::Invalid),
    }
}

fn target(form: &Fields) -> Result<(String, i64)> {
    let id = super::field_id(form.get("operator"))?.ok_or(Error::Invalid)?;
    let revision = required(form, "revision")?
        .parse::<i64>()
        .ok()
        .filter(|revision| *revision > 0)
        .ok_or(Error::Invalid)?;
    Ok((id.to_owned(), revision))
}

fn new_password(form: &Fields, username: &str) -> Result<Zeroizing<String>> {
    let password = required(form, "password")?;
    if password == required(form, "password_confirm")? && valid_password(password, username) {
        Ok(Zeroizing::new(password.to_owned()))
    } else {
        Err(Error::Password)
    }
}

fn credential_id(value: &str) -> Result<Vec<u8>> {
    if value.is_empty() || value.len() > 2048 || !value.len().is_multiple_of(2) {
        return Err(Error::Invalid);
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|bytes| {
            std::str::from_utf8(bytes)
                .ok()
                .and_then(|digits| u8::from_str_radix(digits, 16).ok())
                .ok_or(Error::Invalid)
        })
        .collect()
}
