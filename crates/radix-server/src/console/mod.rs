//! Browser presentation on the opt-in management HTTPS origin.
mod http;
mod pages;
mod sessions;
mod ui;

pub(crate) use http::{Request, Response, is_console, valid_origin};

use crate::{
    config::{Config, hex32},
    https, tls,
};
use http::{Endpoint, Fields, query_value};
use pages::{ConsoleData, ConsoleService, Context, Filters, Notice, PageData, Review};
use radix_store::{
    AuditError, ConsoleError, ConsoleRole, ConsoleSessionFilter, EnrollmentError, PolicyAction,
    PolicyError, Revocation, RevocationReason, RevokeError, Store,
};
use rustls::pki_types::UnixTime;
use sessions::{Identity, Peer, Proof, Sessions, hex, secret};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tokio::{
    sync::{Semaphore, mpsc, oneshot},
    time::timeout,
};
use ui::{Actor, Tone};
use zeroize::Zeroizing;

const DEFAULT_LIMIT: u16 = 25;
const LOGIN: &str = "/console/login";
const HOME: &str = "/console/";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Page {
    Overview,
    Devices,
    Sessions,
    Network,
    Credentials,
    Policies,
    Enforcement,
    Diagnostics,
    Audit,
    System,
}

impl Page {
    const ALL: [Self; 10] = [
        Self::Overview,
        Self::Devices,
        Self::Sessions,
        Self::Network,
        Self::Credentials,
        Self::Policies,
        Self::Enforcement,
        Self::Diagnostics,
        Self::Audit,
        Self::System,
    ];

    fn from_path(path: &str) -> Option<Self> {
        if path == "/console" {
            return Some(Self::Overview);
        }
        Self::ALL.into_iter().find(|page| page.path() == path)
    }

    pub(super) fn path(self) -> &'static str {
        match self {
            Self::Overview => HOME,
            Self::Devices => "/console/devices",
            Self::Sessions => "/console/sessions",
            Self::Network => "/console/network",
            Self::Credentials => "/console/credentials",
            Self::Policies => "/console/policies",
            Self::Enforcement => "/console/enforcement",
            Self::Diagnostics => "/console/diagnostics",
            Self::Audit => "/console/audit",
            Self::System => "/console/system",
        }
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Devices => "Devices",
            Self::Sessions => "Sessions",
            Self::Network => "Network",
            Self::Credentials => "Credentials",
            Self::Policies => "Policies",
            Self::Enforcement => "Enforcement",
            Self::Diagnostics => "Diagnostics",
            Self::Audit => "Audit",
            Self::System => "System",
        }
    }
}

pub(crate) struct Console {
    origins: Vec<String>,
    sessions: Mutex<Sessions>,
    database: PathBuf,
    system: ConsoleData,
}

#[derive(Clone, Copy)]
enum Error {
    Invalid,
    Forbidden,
    Missing,
    Conflict,
    Storage,
}

impl Error {
    fn response(self) -> Response {
        let (status, title, message) = match self {
            Self::Invalid => (400, "Invalid request", "Check the input and try again."),
            Self::Forbidden => (
                403,
                "Access denied",
                "Sign in with an enabled operator account that has permission for this action.",
            ),
            Self::Missing => (
                404,
                "Record unavailable",
                "Return to the console and check the selected record.",
            ),
            Self::Conflict => (
                409,
                "Review the current record",
                "The review expired or the record changed. Read the current state before confirming a new request.",
            ),
            Self::Storage => (
                503,
                "Management temporarily unavailable",
                "Check the current record and audit history before retrying any change.",
            ),
        };
        Response::error(status, title, message)
    }
}

impl From<ConsoleError> for Error {
    fn from(error: ConsoleError) -> Self {
        match error {
            ConsoleError::Invalid => Self::Invalid,
            ConsoleError::Forbidden => Self::Forbidden,
            ConsoleError::Conflict => Self::Conflict,
            ConsoleError::Storage => Self::Storage,
        }
    }
}

impl From<PolicyError> for Error {
    fn from(error: PolicyError) -> Self {
        match error {
            PolicyError::Invalid => Self::Invalid,
            PolicyError::Forbidden => Self::Forbidden,
            PolicyError::Conflict => Self::Conflict,
            PolicyError::Storage => Self::Storage,
        }
    }
}

type Result<T> = std::result::Result<T, Error>;

enum Action {
    Policy {
        device: String,
        expected_version: i64,
        action: PolicyAction,
    },
    Invite {
        device: String,
        digest: [u8; 32],
        ttl_secs: u32,
        renewal: bool,
    },
    Revoke {
        device: String,
        reason: RevocationReason,
    },
}

impl Action {
    fn page(&self) -> Page {
        match self {
            Self::Policy { .. } => Page::Policies,
            Self::Invite { .. } => Page::Credentials,
            Self::Revoke { .. } => Page::Enforcement,
        }
    }
}

enum Applied {
    Policy(String, bool),
    Invite {
        device: String,
        token: Zeroizing<[u8; 32]>,
        ttl_secs: u32,
    },
    Revoke(String, Revocation),
}

pub(crate) struct Job {
    console: Arc<Console>,
    transport: Arc<https::Transport>,
    proof: Proof,
    action: Action,
    reply: oneshot::Sender<Result<Applied>>,
}

impl Job {
    pub(crate) fn process(self, db: &mut Store) {
        if !self.reply.is_closed() {
            let result = self.apply(db);
            let _ = self.reply.send(result);
        }
    }

    fn apply(&self, db: &mut Store) -> Result<Applied> {
        let identity = self.console.identity(&self.proof)?.0;
        let current = db.console_operator(&identity.token)?;
        if current.role != ConsoleRole::Admin || current.id != identity.operator.id {
            return Err(Error::Forbidden);
        }
        self.transport.server.check().map_err(|_| Error::Storage)?;
        if self.proof.peer.not_after <= UnixTime::now().as_secs() {
            return Err(Error::Forbidden);
        }
        match &self.action {
            Action::Policy {
                device,
                expected_version,
                action,
            } => {
                db.change_policy(&identity.token, device, *expected_version, *action)?;
                Ok(Applied::Policy(
                    device.clone(),
                    matches!(action, PolicyAction::Rollback(_)),
                ))
            }
            Action::Invite {
                device,
                digest,
                ttl_secs,
                renewal,
            } => {
                let records = db.console_devices(&identity.token, None, Some(device), 1)?;
                if records
                    .first()
                    .is_none_or(|record| (record.credential_count > 0) != *renewal)
                {
                    return Err(Error::Conflict);
                }
                let invitation = secret().ok_or(Error::Storage)?;
                db.invite(&identity.token, device, digest, &invitation, *ttl_secs)
                    .map_err(|error| match error {
                        EnrollmentError::Forbidden => Error::Conflict,
                        EnrollmentError::Storage => Error::Storage,
                    })?;
                Ok(Applied::Invite {
                    device: device.clone(),
                    token: invitation,
                    ttl_secs: *ttl_secs,
                })
            }
            Action::Revoke { device, reason } => {
                let revoked = db.revoke_device(&identity.token, device, *reason).map_err(
                    |error| match error {
                        RevokeError::Forbidden => Error::Forbidden,
                        RevokeError::NotFound => Error::Missing,
                        RevokeError::Storage => Error::Storage,
                    },
                )?;
                Ok(Applied::Revoke(device.clone(), revoked))
            }
        }
    }
}

pub(crate) struct Resources {
    pub(crate) readers: Arc<Semaphore>,
    pub(crate) transport: Arc<https::Transport>,
    pub(crate) writer: mpsc::Sender<https::Job>,
}

impl Console {
    pub(crate) fn from_config(config: &Config, active_issuer: Option<&str>) -> Option<Arc<Self>> {
        let origins = config.console.as_ref()?.origins.clone();
        let mut services = Vec::new();
        let mut add =
            |name: &'static str, binds: &[SocketAddr], trust: &'static str, mode: Option<&str>| {
                services.push(ConsoleService {
                    name,
                    binds: binds.to_vec(),
                    trust,
                    mode: mode.map(str::to_owned),
                });
            };
        if let Some(service) = &config.management {
            add(
                "Management HTTPS",
                &service.bind,
                "Operator client CA",
                Some(&service.post_quantum),
            );
        }
        if let Some(service) = &config.enrollment {
            add(
                "Enrollment HTTPS",
                &service.bind,
                "Device trust bundle",
                Some(&service.post_quantum),
            );
        }
        if let Some(service) = &config.radsec {
            add(
                "RadSec",
                &service.bind,
                "NAS client CA and pins",
                Some(&service.post_quantum),
            );
        }
        if !config.auth_bind.is_empty() {
            add(
                "RADIUS authentication",
                &config.auth_bind,
                "Registered NAS sources",
                None,
            );
            add(
                "RADIUS accounting",
                &config.acct_bind,
                "Registered NAS sources",
                None,
            );
        }
        if let Some(service) = &config.eap_tls {
            add(
                "EAP-TLS",
                &[],
                "Device trust bundle",
                Some(&service.post_quantum),
            );
        }
        Some(Arc::new(Self {
            origins,
            database: config.database.clone(),
            sessions: Mutex::new(Sessions::default()),
            system: ConsoleData {
                services,
                tls_approval: None,
                requires_tls_approval: config.require_tls_approval,
                issuer_ids: active_issuer.into_iter().map(str::to_owned).collect(),
                version: env!("CARGO_PKG_VERSION"),
            },
        }))
    }

    fn sessions(&self) -> std::sync::MutexGuard<'_, Sessions> {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn identity(&self, proof: &Proof) -> Result<(Identity, Zeroizing<[u8; 32]>)> {
        self.sessions().identity(proof).ok_or(Error::Forbidden)
    }

    async fn read<T: Send + 'static>(
        &self,
        resources: &Resources,
        operation: impl FnOnce(&Store) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let permit = resources
            .readers
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Storage)?;
        let path = self.database.clone();
        let transport = resources.transport.clone();
        let task = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            transport.server.check().map_err(|_| Error::Storage)?;
            let store = Store::open_readonly(&path).map_err(|_| Error::Storage)?;
            operation(&store)
        });
        timeout(https::LIMIT, task)
            .await
            .map_err(|_| Error::Storage)?
            .map_err(|_| Error::Storage)?
    }

    pub(crate) async fn serve(
        self: Arc<Self>,
        request: Request,
        client: tls::Peer,
        resources: Resources,
    ) -> Response {
        self.dispatch(request, client, resources)
            .await
            .unwrap_or_else(Error::response)
    }

    async fn dispatch(
        self: Arc<Self>,
        request: Request,
        client: tls::Peer,
        resources: Resources,
    ) -> Result<Response> {
        let origin = format!("https://{}", request.host);
        if !self.origins.contains(&origin)
            || client.not_after <= UnixTime::now().as_secs()
            || (request.post && request.origin.as_deref() != Some(origin.as_str()))
        {
            return Err(Error::Forbidden);
        }
        match request.endpoint {
            Endpoint::Styles => return Ok(Response::asset("text/css; charset=utf-8", ui::CSS)),
            Endpoint::Script => {
                return Ok(Response::asset("text/javascript; charset=utf-8", ui::JS));
            }
            Endpoint::Missing => return Err(Error::Missing),
            _ => {}
        }
        let peer = Peer {
            fingerprint: client.fingerprint,
            host: request.host.clone(),
            not_after: client.not_after,
        };
        let proof = request.session.map(|id| Proof {
            id,
            peer: peer.clone(),
        });
        let form = if request.post {
            let body = Fields::decode(&request.body).ok_or(Error::Invalid)?;
            let csrf = body
                .get("csrf")
                .and_then(|value| hex32(value.as_bytes()))
                .ok_or(Error::Forbidden)?;
            if !proof
                .as_ref()
                .is_some_and(|proof| self.sessions().csrf(proof, &csrf))
            {
                return Err(Error::Forbidden);
            }
            body
        } else {
            Fields::default()
        };
        if request.endpoint == Endpoint::Login {
            return self
                .login(request.post, proof.as_ref(), &peer, form, &resources)
                .await;
        }
        let Some(proof) = proof else {
            return Ok(Response::redirect(LOGIN));
        };
        if request.endpoint == Endpoint::Logout {
            if !form.only(&["csrf"]) {
                return Err(Error::Invalid);
            }
            self.sessions().forget(&proof);
            return Ok(Response::redirect(LOGIN).cookie(&proof.peer.host, "", Some(0)));
        }
        let Ok((identity, csrf)) = self.identity(&proof) else {
            return Ok(Response::redirect(LOGIN));
        };
        let token = identity.token.clone();
        let current = self
            .read(&resources, move |store| Ok(store.console_operator(&token)?))
            .await;
        match current {
            Ok(current)
                if current.id == identity.operator.id && current.role == identity.operator.role => {
            }
            Ok(_) | Err(Error::Forbidden) => {
                self.sessions().forget(&proof);
                return Ok(Response::redirect(LOGIN).cookie(&proof.peer.host, "", Some(0)));
            }
            Err(error) => return Err(error),
        }
        let csrf = hex(&csrf);
        let actor = Actor {
            id: &identity.operator.id,
            role: identity.operator.role.as_str(),
            csrf: &csrf,
        };
        let context = |filters, notice| Context {
            actor: Actor { ..actor },
            filters,
            notice,
            configured_enrollment: !self.system.issuer_ids.is_empty(),
        };
        match request.endpoint {
            Endpoint::Page(page) => {
                let query = Query::parse(page, &request.query)?;
                let data = self
                    .page(page, query.clone(), identity.token, &resources)
                    .await?;
                let notice = self
                    .sessions()
                    .notice(&proof, page, query.device.as_deref())
                    .map(|message| Notice {
                        message,
                        tone: Tone::Good,
                    });
                Ok(Response::html(
                    200,
                    pages::render(page, data, &context(query.filters(), notice)),
                ))
            }
            Endpoint::Diagnostics => {
                if !form.only(&["csrf", "address", "limit"]) {
                    return Err(Error::Invalid);
                }
                let address = form.get("address").ok_or(Error::Invalid)?.trim();
                let limit = limit(form.get("limit"))?;
                let filters = Filters {
                    limit: Some(limit),
                    ..Filters::default()
                };
                let (data, warning) = match address.parse().ok().filter(|_| address.len() <= 100) {
                    Some(filter) => {
                        let results = self
                            .read(&resources, move |db| {
                                db.audit_search(&identity.token, filter, limit)
                                    .map_err(|error| match error {
                                        AuditError::Forbidden => Error::Forbidden,
                                        AuditError::Invalid => Error::Invalid,
                                        AuditError::Storage => Error::Storage,
                                    })
                            })
                            .await?;
                        (
                            PageData::Diagnostics {
                                address: address.to_owned(),
                                results: Some(results),
                            },
                            None,
                        )
                    }
                    None => (
                        PageData::Diagnostics {
                            address: address.chars().take(100).collect(),
                            results: None,
                        },
                        Some(Notice {
                            message: "Enter a valid IPv4 or IPv6 address or a network-aligned prefix.",
                            tone: Tone::Bad,
                        }),
                    ),
                };
                Ok(Response::html(
                    if warning.is_some() { 400 } else { 200 },
                    pages::render(Page::Diagnostics, data, &context(filters, warning)),
                ))
            }
            Endpoint::Review(page) => {
                admin(&identity)?;
                let (action, review) = self.review(page, form, identity.token, &resources).await?;
                let confirmation = self
                    .sessions()
                    .review(&proof, action)
                    .ok_or(Error::Storage)?;
                let data = PageData::Review {
                    review,
                    confirmation: hex(&confirmation).to_string(),
                };
                Ok(Response::html(
                    200,
                    pages::render(page, data, &context(Filters::default(), None)),
                ))
            }
            Endpoint::Apply(page) => {
                admin(&identity)?;
                if !form.only(&["csrf", "confirmation"]) {
                    return Err(Error::Invalid);
                }
                let confirmation = form
                    .get("confirmation")
                    .and_then(|value| hex32(value.as_bytes()))
                    .ok_or(Error::Invalid)?;
                let action = self
                    .sessions()
                    .consume(&proof, page, &confirmation)
                    .ok_or(Error::Conflict)?;
                let (reply, result) = oneshot::channel();
                resources
                    .writer
                    .try_send(https::Job::Console(Job {
                        console: self.clone(),
                        transport: resources.transport.clone(),
                        proof: proof.clone(),
                        action,
                        reply,
                    }))
                    .map_err(|_| Error::Storage)?;
                match timeout(https::LIMIT, result)
                    .await
                    .map_err(|_| Error::Storage)?
                    .map_err(|_| Error::Storage)??
                {
                    Applied::Policy(device, rollback) => {
                        let message = if rollback {
                            "Earlier VLAN restored as a new revision. Existing sessions may retain earlier settings."
                        } else {
                            "Policy revision committed. Existing sessions may retain earlier settings."
                        };
                        Ok(self.redirect_after_change(&proof, page, device, message))
                    }
                    Applied::Revoke(device, revoked) => {
                        let message = if revoked.changed {
                            "Revocation committed. Check independent NAS and endpoint evidence below."
                        } else {
                            "This device was already revoked."
                        };
                        Ok(self.redirect_after_change(&proof, page, device, message))
                    }
                    Applied::Invite {
                        device,
                        token,
                        ttl_secs,
                    } => {
                        let data = PageData::InvitationIssued {
                            device,
                            token: hex(&token),
                            ttl_secs: ttl_secs.into(),
                        };
                        Ok(Response::html(
                            200,
                            pages::render(page, data, &context(Filters::default(), None)),
                        ))
                    }
                }
            }
            _ => Err(Error::Missing),
        }
    }

    fn redirect_after_change(
        &self,
        proof: &Proof,
        page: Page,
        device: String,
        message: &'static str,
    ) -> Response {
        let location = format!("{}?device={}", page.path(), query_value(&device));
        self.sessions().set_notice(proof, page, device, message);
        Response::redirect(location)
    }

    async fn login(
        &self,
        post: bool,
        proof: Option<&Proof>,
        peer: &Peer,
        form: Fields,
        resources: &Resources,
    ) -> Result<Response> {
        if !post {
            if proof.is_some_and(|proof| self.identity(proof).is_ok()) {
                return Ok(Response::redirect(HOME));
            }
            let (id, csrf) = self
                .sessions()
                .bootstrap(proof, peer)
                .ok_or(Error::Storage)?;
            return Ok(Response::html(200, ui::login(&hex(&csrf), None)).cookie(
                &peer.host,
                &hex(&id),
                None,
            ));
        }
        let proof = proof.ok_or(Error::Forbidden)?;
        if !form.only(&["csrf", "token"]) || self.identity(proof).is_ok() {
            return Err(Error::Forbidden);
        }
        let token = form
            .get("token")
            .and_then(|token| hex32(token.trim().as_bytes()))
            .map(Zeroizing::new);
        let csrf = form.get("csrf").ok_or(Error::Forbidden)?;
        let invalid = || {
            Response::html(
                403,
                ui::login(csrf, Some("That operator token could not sign in.")),
            )
        };
        let Some(token) = token else {
            return Ok(invalid());
        };
        let credential = token.clone();
        match self
            .read(resources, move |db| Ok(db.console_operator(&credential)?))
            .await
        {
            Ok(operator) => {
                let id = self
                    .sessions()
                    .authenticate(proof, Identity { token, operator })
                    .ok_or(Error::Forbidden)?;
                Ok(Response::redirect(HOME).cookie(&peer.host, &hex(&id), None))
            }
            Err(Error::Forbidden) => Ok(invalid()),
            Err(error) => Err(error),
        }
    }

    async fn page(
        &self,
        page: Page,
        query: Query,
        token: Zeroizing<[u8; 32]>,
        resources: &Resources,
    ) -> Result<PageData> {
        let mut system = (page == Page::System).then(|| self.system.clone());
        self.read(resources, move |db| {
            let device = query.device.as_deref();
            let limit = query.limit.unwrap_or(DEFAULT_LIMIT);
            Ok(match page {
                Page::Overview => PageData::Overview(db.console_overview(&token, limit)?),
                Page::Devices => {
                    let rows = db.console_devices(&token, query.q.as_deref(), None, limit)?;
                    let selected = if let Some(id) = device {
                        Some(
                            db.console_devices(&token, None, Some(id), 1)?
                                .pop()
                                .ok_or(Error::Missing)?,
                        )
                    } else {
                        None
                    };
                    PageData::Devices { rows, selected }
                }
                Page::Sessions => {
                    let rows = db.console_sessions(
                        &token,
                        ConsoleSessionFilter {
                            query: query.q.as_deref(),
                            device,
                            nas: query.nas.as_deref(),
                            open: query.open.as_deref().map(|state| state == "open"),
                            transport: query.transport.as_deref(),
                            trace_id: None,
                        },
                        limit,
                    )?;
                    let selected = if let Some(id) = query.session {
                        Some(
                            db.console_sessions(
                                &token,
                                ConsoleSessionFilter {
                                    device,
                                    nas: query.nas.as_deref(),
                                    trace_id: Some(id),
                                    ..ConsoleSessionFilter::default()
                                },
                                1,
                            )?
                            .pop()
                            .ok_or(Error::Missing)?,
                        )
                    } else {
                        None
                    };
                    PageData::Sessions { rows, selected }
                }
                Page::Network => {
                    PageData::Network(db.console_nas(&token, query.nas.as_deref(), limit)?)
                }
                Page::Credentials => {
                    PageData::Credentials(db.console_enrollment(&token, device, limit)?)
                }
                Page::Policies => PageData::Policies {
                    policy: device
                        .map(|id| db.console_policy(&token, id, limit))
                        .transpose()?,
                },
                Page::Enforcement => {
                    let selected = if let Some(id) = device {
                        Some(
                            db.console_devices(&token, None, Some(id), 1)?
                                .pop()
                                .ok_or(Error::Missing)?,
                        )
                    } else {
                        None
                    };
                    PageData::Enforcement {
                        evidence: db.console_enforcement(&token, device, limit)?,
                        device: selected,
                    }
                }
                Page::Diagnostics => PageData::Diagnostics {
                    address: String::new(),
                    results: None,
                },
                Page::Audit => PageData::Audit(db.console_audit(
                    &token,
                    query.action.as_deref(),
                    query.q.as_deref(),
                    limit,
                )?),
                Page::System => {
                    db.console_operator(&token)?;
                    let mut data = system.take().ok_or(Error::Storage)?;
                    data.tls_approval = db
                        .approved_tls()
                        .map_err(|_| Error::Storage)?
                        .map(|approval| approval.version);
                    PageData::System(data)
                }
            })
        })
        .await
    }

    async fn review(
        &self,
        page: Page,
        form: Fields,
        token: Zeroizing<[u8; 32]>,
        resources: &Resources,
    ) -> Result<(Action, Review)> {
        if page == Page::Credentials && self.system.issuer_ids.is_empty() {
            return Err(Error::Conflict);
        }
        self.read(resources, move |db| {
            let device = field_id(form.get("device"))?
                .ok_or(Error::Invalid)?
                .to_owned();
            match page {
                Page::Policies => review_policy(db, &token, device, &form),
                Page::Credentials => {
                    if !form.only(&["csrf", "device", "csr_sha256", "ttl_secs"]) {
                        return Err(Error::Invalid);
                    }
                    let digest = form
                        .get("csr_sha256")
                        .and_then(|digest| hex32(digest.trim().as_bytes()))
                        .ok_or(Error::Invalid)?;
                    let ttl_secs: u32 = form
                        .get("ttl_secs")
                        .and_then(|value| value.parse().ok())
                        .filter(|ttl| (1..=3600).contains(ttl))
                        .ok_or(Error::Invalid)?;
                    db.console_policy(&token, &device, 1)?;
                    let record = db
                        .console_devices(&token, None, Some(&device), 1)?
                        .pop()
                        .ok_or(Error::Missing)?;
                    let renewal = record.credential_count > 0;
                    let review = Review::Invitation {
                        device: device.clone(),
                        csr_sha256: hex(&digest).to_string(),
                        ttl_secs: ttl_secs.into(),
                        renewal,
                    };
                    Ok((
                        Action::Invite {
                            device,
                            digest,
                            ttl_secs,
                            renewal,
                        },
                        review,
                    ))
                }
                Page::Enforcement => {
                    if !form.only(&["csrf", "device", "reason"]) {
                        return Err(Error::Invalid);
                    }
                    let reason = match form.get("reason") {
                        Some("lost") => RevocationReason::Lost,
                        Some("compromised") => RevocationReason::Compromised,
                        Some("retired") => RevocationReason::Retired,
                        _ => return Err(Error::Invalid),
                    };
                    db.console_devices(&token, None, Some(&device), 1)?
                        .pop()
                        .ok_or(Error::Missing)?;
                    let review = Review::Revocation {
                        device: device.clone(),
                        reason,
                    };
                    Ok((Action::Revoke { device, reason }, review))
                }
                _ => Err(Error::Invalid),
            }
        })
        .await
    }
}

fn admin(identity: &Identity) -> Result<()> {
    if identity.operator.role == ConsoleRole::Admin {
        Ok(())
    } else {
        Err(Error::Forbidden)
    }
}

fn review_policy(
    db: &Store,
    token: &[u8; 32],
    device: String,
    form: &Fields,
) -> Result<(Action, Review)> {
    if !form.only(&[
        "csrf",
        "device",
        "expected_version",
        "vlan",
        "restore_version",
    ]) {
        return Err(Error::Invalid);
    }
    let expected_version = form
        .get("expected_version")
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|version| *version > 0)
        .ok_or(Error::Invalid)?;
    let policy = db.console_policy(token, &device, 100)?;
    if policy.current.version != expected_version {
        return Err(Error::Conflict);
    }
    let (action, proposed_vlan, restore_version) =
        match (form.get("vlan"), form.get("restore_version")) {
            (Some(value), None) => {
                let vlan = value
                    .parse::<u16>()
                    .ok()
                    .filter(|vlan| (1..=4094).contains(vlan))
                    .ok_or(Error::Invalid)?;
                (PolicyAction::Set(vlan), vlan, None)
            }
            (None, Some(value)) => {
                let version = value
                    .parse::<i64>()
                    .ok()
                    .filter(|version| (1..expected_version).contains(version))
                    .ok_or(Error::Invalid)?;
                let previous = policy
                    .history
                    .iter()
                    .find(|revision| revision.version == version)
                    .ok_or(Error::Conflict)?;
                (
                    PolicyAction::Rollback(version),
                    previous.vlan,
                    Some(version),
                )
            }
            _ => return Err(Error::Invalid),
        };
    let review = Review::Policy {
        device: device.clone(),
        expected_version,
        current_vlan: policy.current.vlan,
        proposed_vlan,
        restore_version,
    };
    Ok((
        Action::Policy {
            device,
            expected_version,
            action,
        },
        review,
    ))
}

#[derive(Clone, Default)]
struct Query {
    device: Option<String>,
    session: Option<i64>,
    nas: Option<String>,
    q: Option<String>,
    open: Option<String>,
    transport: Option<String>,
    action: Option<String>,
    limit: Option<u16>,
}

impl Query {
    fn parse(page: Page, fields: &Fields) -> Result<Self> {
        if !fields.only(match page {
            Page::Overview => &["limit"],
            Page::Devices => &["device", "q", "limit"],
            Page::Sessions => &[
                "device",
                "session",
                "nas",
                "q",
                "open",
                "transport",
                "limit",
            ],
            Page::Network => &["nas", "limit"],
            Page::Credentials | Page::Policies | Page::Enforcement => &["device", "limit"],
            Page::Audit => &["action", "q", "limit"],
            _ => &[],
        }) {
            return Err(Error::Invalid);
        }
        let session = fields
            .get("session")
            .map(|value| {
                value
                    .parse::<i64>()
                    .ok()
                    .filter(|id| *id > 0)
                    .ok_or(Error::Invalid)
            })
            .transpose()?;
        let open = field_id(fields.get("open"))?;
        let transport = field_id(fields.get("transport"))?;
        if open.is_some_and(|state| !matches!(state, "open" | "closed"))
            || transport.is_some_and(|value| !matches!(value, "udp" | "radsec"))
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            device: field_id(fields.get("device"))?.map(str::to_owned),
            session,
            nas: field_id(fields.get("nas"))?.map(str::to_owned),
            q: field_id(fields.get("q"))?.map(str::to_owned),
            open: open.map(str::to_owned),
            transport: transport.map(str::to_owned),
            action: field_id(fields.get("action"))?.map(str::to_owned),
            limit: fields
                .get("limit")
                .map(|value| limit(Some(value)))
                .transpose()?,
        })
    }

    fn filters(&self) -> Filters<'_> {
        Filters {
            device: self.device.as_deref(),
            session: self.session,
            nas: self.nas.as_deref(),
            q: self.q.as_deref(),
            open: self.open.as_deref(),
            transport: self.transport.as_deref(),
            action: self.action.as_deref(),
            limit: self.limit,
        }
    }
}

fn field_id(field: Option<&str>) -> Result<Option<&str>> {
    let field = field.filter(|field| !field.is_empty());
    if field.is_some_and(|field| field.len() > 256 || field.chars().any(char::is_control)) {
        return Err(Error::Invalid);
    }
    Ok(field)
}

fn limit(field: Option<&str>) -> Result<u16> {
    field.map_or(Ok(DEFAULT_LIMIT), |value| {
        value
            .parse()
            .ok()
            .filter(|limit| (1..=100).contains(limit))
            .ok_or(Error::Invalid)
    })
}
