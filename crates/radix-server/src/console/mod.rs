//! Browser presentation on the opt-in management HTTPS origin.
mod http;
mod managed;
mod pages;
mod passkeys;
pub(crate) mod passwords;
mod qr;
mod sessions;
mod ui;

pub(crate) use http::{Request, Response, is_console, valid_origin};
pub(crate) use managed::Job as OperatorJob;

use crate::{
    config::{Config, hex32},
    https,
    issuer::Issuer,
    tls,
};
use base64::Engine as _;
use http::{Endpoint, Fields, InventoryRoute, PasskeyRoute};
use pages::{ConsoleData, ConsoleService, Context, Filters, Notice, PageData, Pagination, Review};
use radix_store::{
    AuditError, ConsoleAccessFilter, ConsoleAuditTimeRange, ConsoleError, ConsolePage,
    ConsoleSessionFilter, EnrollmentError, OperatorAccess, OperatorAuth, OperatorCapability,
    OperatorLevel, Paged, PolicyAction, PolicyError, Revocation, RevocationReason, RevokeError,
    SelfEnrollmentInfo, Store,
};
use rustls::pki_types::{CertificateDer, UnixTime, pem::PemObject};
use sessions::{Identity, LoginState, Peer, Proof, Sessions, hex, secret};
use sha2::{Digest, Sha256};
use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tokio::{
    sync::{Semaphore, mpsc, oneshot},
    time::timeout,
};
use ui::{Actor, Locale, Preferences, Theme, Tone};
use x509_cert::der::DateTime;
use zeroize::Zeroizing;

const DEFAULT_LIMIT: u16 = 25;
/// Per-NAS override revisions shown on one Policies page history page.
const NAS_HISTORY_PAGE_SIZE: u16 = 100;
const LOGIN: &str = "/console/login";
const HOME: &str = "/console/";
const AUDIT_RESULTS_ID: &str = "audit-results";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Page {
    Overview,
    Owners,
    Devices,
    Sessions,
    Network,
    Credentials,
    Policies,
    Enforcement,
    Diagnostics,
    Audit,
    System,
    Operators,
    Account,
}

impl Page {
    const ALL: [Self; 13] = [
        Self::Overview,
        Self::Owners,
        Self::Devices,
        Self::Sessions,
        Self::Network,
        Self::Credentials,
        Self::Policies,
        Self::Enforcement,
        Self::Diagnostics,
        Self::Audit,
        Self::System,
        Self::Operators,
        Self::Account,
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
            Self::Owners => "/console/owners",
            Self::Devices => "/console/devices",
            Self::Sessions => "/console/sessions",
            Self::Network => "/console/network",
            Self::Credentials => "/console/credentials",
            Self::Policies => "/console/policies",
            Self::Enforcement => "/console/enforcement",
            Self::Diagnostics => "/console/diagnostics",
            Self::Audit => "/console/audit",
            Self::System => "/console/system",
            Self::Operators => "/console/operators",
            Self::Account => "/console/account",
        }
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Owners => "Owners",
            Self::Devices => "Devices",
            Self::Sessions => "Sessions",
            Self::Network => "Network",
            Self::Credentials => "Credentials",
            Self::Policies => "Policies",
            Self::Enforcement => "Enforcement",
            Self::Diagnostics => "Diagnostics",
            Self::Audit => "Audit",
            Self::System => "System",
            Self::Operators => "Operators",
            Self::Account => "Operator settings",
        }
    }

    pub(super) fn allows(self, access: OperatorAccess) -> bool {
        match self {
            Self::Diagnostics => access.allows(OperatorCapability::Diagnostics),
            Self::Audit => access.allows(OperatorCapability::Audit),
            Self::Operators => access.level() == OperatorLevel::Admin,
            _ => true,
        }
    }

    fn require_change(self, access: OperatorAccess) -> Result<()> {
        let capability = match self {
            Self::Owners | Self::Devices => {
                return if access.level() == OperatorLevel::Admin {
                    Ok(())
                } else {
                    Err(Error::Forbidden)
                };
            }
            Self::Policies => OperatorCapability::ChangePolicy,
            Self::Credentials => OperatorCapability::IssueInvitation,
            Self::Enforcement => OperatorCapability::RevokeDevice,
            _ => return Err(Error::Invalid),
        };
        if access.allows(capability) {
            Ok(())
        } else {
            Err(Error::Forbidden)
        }
    }
}

pub(crate) struct Console {
    origins: Vec<String>,
    sessions: Mutex<Sessions>,
    database: PathBuf,
    system: ConsoleData,
    managed: Option<managed::Managed>,
    enrollment_issuer: Option<Arc<Issuer>>,
    enrollment_ca_der: Option<Vec<u8>>,
}

enum LoginView {
    Form,
    State,
    StaleForm,
}

#[derive(Clone, Copy)]
enum Error {
    Invalid,
    CsrInvalid(&'static str),
    AuditTime,
    RenewalUnavailable,
    Password,
    Limited,
    Forbidden,
    Missing,
    Conflict,
    Storage,
}

impl Error {
    fn response(self, preferences: Preferences) -> Response {
        self.response_to(preferences, None)
    }

    fn response_to(self, preferences: Preferences, back: Option<&BackTarget>) -> Response {
        let (status, title, message) = match self {
            Self::Invalid => (400, "Invalid request", "Check the input and try again."),
            Self::CsrInvalid(reason) => (400, "Invalid certificate request (CSR)", reason),
            Self::AuditTime => (
                400,
                "Invalid request",
                "Enter a valid time range. The start must be at or before the end.",
            ),
            Self::Password => (
                400,
                "Password requirements",
                "Enter matching passwords with 15 to 128 characters, different from the username.",
            ),
            Self::Limited => (429, "Too many attempts", "Wait a minute and try again."),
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
            Self::RenewalUnavailable => (
                409,
                "Renewal unavailable",
                "Renewal requires a valid certificate. Check the device status and contact an administrator to verify the device.",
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
        match back {
            Some(back) => Response::html(
                status,
                ui::error_with_back(status, title, message, preferences, Some(back)),
            ),
            None => Response::error(status, title, message, preferences),
        }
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

#[derive(Clone, Copy)]
enum NasPolicyChange {
    Set(u16),
    Clear,
    /// Restore the VLAN recorded by an earlier revision of the same NAS override.
    Rollback(i64),
}

enum Action {
    DeviceProfile {
        device: String,
        version: i64,
        name: String,
        kind: String,
    },
    Policy {
        device: String,
        expected_version: i64,
        action: PolicyAction,
    },
    NasPolicy {
        device: String,
        nas_id: String,
        expected_version: i64,
        change: NasPolicyChange,
    },
    Invite {
        device: String,
        digest: Option<[u8; 32]>,
        ttl_secs: u32,
        renewal: bool,
        recovery: bool,
    },
    ReplaceCredential {
        device: String,
        ttl_secs: u32,
    },
    CreateUser {
        user_id: String,
        username: String,
        kind: radix_store::UserKind,
        department: Option<String>,
        contact: Option<String>,
        expires_at: Option<i64>,
    },
    UserProfile {
        user_id: String,
        expected_version: i64,
        kind: radix_store::UserKind,
        department: Option<String>,
        contact: Option<String>,
        expires_at: Option<i64>,
    },
    UserStatus {
        user_id: String,
        active: bool,
    },
    CreateDevice {
        device_id: String,
        user_id: String,
        vlan: u16,
        name: String,
        kind: String,
    },
    ReassignDevice {
        device: String,
        new_user_id: String,
    },
    Revoke {
        device: String,
        reason: RevocationReason,
    },
}

impl Action {
    fn page(&self) -> Page {
        match self {
            Self::CreateUser { .. } | Self::UserStatus { .. } | Self::UserProfile { .. } => {
                Page::Owners
            }
            Self::DeviceProfile { .. }
            | Self::CreateDevice { .. }
            | Self::ReassignDevice { .. } => Page::Devices,
            Self::Policy { .. } | Self::NasPolicy { .. } => Page::Policies,
            Self::Invite { .. } | Self::ReplaceCredential { .. } => Page::Credentials,
            Self::Revoke { .. } => Page::Enforcement,
        }
    }
}

enum Applied {
    DeviceProfile(String),
    UserCreated,
    UserProfileUpdated(String),
    UserStatus(bool),
    DeviceCreated(String),
    DeviceReassigned(String, u64),
    Policy(String, bool),
    NasPolicy(String, NasPolicyChange),
    Invite {
        device: String,
        token: Zeroizing<[u8; 32]>,
        ttl_secs: u32,
        self_service: bool,
        replaced_revoked: Option<u64>,
    },
    Revoke(String, Revocation),
}

pub(crate) struct SelfEnrollJob {
    issuer: Arc<Issuer>,
    token: Zeroizing<[u8; 32]>,
    csr_der: Vec<u8>,
    reply: oneshot::Sender<Result<(Vec<u8>, SelfEnrollmentInfo)>>,
}

impl SelfEnrollJob {
    pub(crate) fn process(self, db: &mut Store) {
        if self.reply.is_closed() {
            return;
        }
        let result = self.execute(db);
        let _ = self.reply.send(result);
    }

    fn execute(&self, db: &mut Store) -> Result<(Vec<u8>, SelfEnrollmentInfo)> {
        let info = db
            .lookup_self_enrollment(&self.token)
            .map_err(|err| match err {
                EnrollmentError::Forbidden => Error::Forbidden,
                EnrollmentError::Storage => Error::Storage,
            })?;
        let csr_hash: [u8; 32] = Sha256::digest(&self.csr_der).into();
        let der = db
            .issue_with_owner_cap(&self.token, &csr_hash, self.issuer.id(), None, |cap| {
                self.issuer.issue_with_cap(&self.csr_der, cap)
            })
            .map_err(|err| match err {
                EnrollmentError::Forbidden => Error::Forbidden,
                EnrollmentError::Storage => Error::Storage,
            })?;
        Ok((der, info))
    }
}

struct PageView {
    data: PageData,
    has_next: bool,
    snapshot: Option<i64>,
}

impl PageView {
    fn plain(data: PageData) -> Self {
        Self {
            data,
            has_next: false,
            snapshot: None,
        }
    }

    fn paged<T>(page: Paged<T>, render: impl FnOnce(T) -> PageData) -> Self {
        Self {
            data: render(page.data),
            has_next: page.has_next,
            snapshot: None,
        }
    }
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
        let current = db.console_operator(identity.auth())?;
        if current.role != identity.operator.role || current.id != identity.operator.id {
            return Err(Error::Forbidden);
        }
        self.action.page().require_change(identity.access)?;
        self.transport.server.check().map_err(|_| Error::Storage)?;
        if self.proof.peer.not_after <= UnixTime::now().as_secs() {
            return Err(Error::Forbidden);
        }
        match &self.action {
            Action::DeviceProfile {
                device,
                version,
                name,
                kind,
            } => {
                db.update_device_profile_as(identity.auth(), device, *version, name, kind)?;
                Ok(Applied::DeviceProfile(device.clone()))
            }
            Action::Policy {
                device,
                expected_version,
                action,
            } => {
                db.change_policy_as(identity.auth(), device, *expected_version, *action)?;
                Ok(Applied::Policy(
                    device.clone(),
                    matches!(action, PolicyAction::Rollback(_)),
                ))
            }
            Action::NasPolicy {
                device,
                nas_id,
                expected_version,
                change,
            } => {
                match change {
                    NasPolicyChange::Set(vlan) => {
                        db.set_nas_policy_as(
                            identity.auth(),
                            nas_id,
                            device,
                            *expected_version,
                            *vlan,
                        )?;
                    }
                    NasPolicyChange::Clear => {
                        db.clear_nas_policy_as(identity.auth(), nas_id, device, *expected_version)?;
                    }
                    NasPolicyChange::Rollback(restore_version) => {
                        db.rollback_nas_policy_as(
                            identity.auth(),
                            nas_id,
                            device,
                            *expected_version,
                            *restore_version,
                        )?;
                    }
                }
                Ok(Applied::NasPolicy(device.clone(), *change))
            }
            Action::Invite {
                device,
                digest,
                ttl_secs,
                renewal,
                recovery,
            } => {
                let records = db.console_devices(identity.auth(), None, Some(device), 1)?;
                let record = records.first().ok_or(Error::Conflict)?;
                if *recovery {
                    if !can_invite_recovery(record) {
                        return Err(Error::RenewalUnavailable);
                    }
                } else if (record.credential_count > 0) != *renewal || !can_invite(record) {
                    return Err(Error::RenewalUnavailable);
                }
                let invitation = secret().ok_or(Error::Storage)?;
                let result = match digest {
                    Some(digest) if *recovery => db.invite_recovery_as(
                        identity.auth(),
                        device,
                        digest,
                        &invitation,
                        *ttl_secs,
                    ),
                    Some(digest) => {
                        db.invite_as(identity.auth(), device, digest, &invitation, *ttl_secs)
                    }
                    None => {
                        if *renewal {
                            return Err(Error::RenewalUnavailable);
                        }
                        db.invite_ticket_as(
                            identity.auth(),
                            device,
                            &invitation,
                            *ttl_secs,
                            *recovery,
                        )
                    }
                };
                result.map_err(|error| match error {
                    EnrollmentError::Forbidden => Error::Conflict,
                    EnrollmentError::Storage => Error::Storage,
                })?;
                Ok(Applied::Invite {
                    device: device.clone(),
                    token: invitation,
                    ttl_secs: *ttl_secs,
                    self_service: digest.is_none(),
                    replaced_revoked: None,
                })
            }
            Action::ReplaceCredential { device, ttl_secs } => {
                if !identity.access.allows(OperatorCapability::IssueInvitation)
                    || !identity.access.allows(OperatorCapability::RevokeDevice)
                {
                    return Err(Error::Forbidden);
                }
                let records = db.console_devices(identity.auth(), None, Some(device), 1)?;
                let record = records.first().ok_or(Error::Conflict)?;
                if !can_replace_credentials(record) {
                    return Err(Error::RenewalUnavailable);
                }
                let invitation = secret().ok_or(Error::Storage)?;
                let revoked = db
                    .replace_credentials_as(identity.auth(), device, &invitation, *ttl_secs)
                    .map_err(|error| match error {
                        EnrollmentError::Forbidden => Error::Conflict,
                        EnrollmentError::Storage => Error::Storage,
                    })?;
                Ok(Applied::Invite {
                    device: device.clone(),
                    token: invitation,
                    ttl_secs: *ttl_secs,
                    self_service: true,
                    replaced_revoked: Some(revoked),
                })
            }
            Action::CreateUser {
                user_id,
                username,
                kind,
                department,
                contact,
                expires_at,
            } => {
                db.create_user_with_profile_as(
                    identity.auth(),
                    user_id,
                    username,
                    &radix_store::UserProfileInput {
                        kind: *kind,
                        department: department.as_deref(),
                        contact: contact.as_deref(),
                        expires_at: *expires_at,
                    },
                )?;
                Ok(Applied::UserCreated)
            }
            Action::UserProfile {
                user_id,
                expected_version,
                kind,
                department,
                contact,
                expires_at,
            } => {
                db.update_user_profile_as(
                    identity.auth(),
                    user_id,
                    *expected_version,
                    &radix_store::UserProfileInput {
                        kind: *kind,
                        department: department.as_deref(),
                        contact: contact.as_deref(),
                        expires_at: *expires_at,
                    },
                )?;
                Ok(Applied::UserProfileUpdated(user_id.clone()))
            }
            Action::UserStatus { user_id, active } => {
                db.set_user_status_as(identity.auth(), user_id, *active)?;
                Ok(Applied::UserStatus(*active))
            }
            Action::CreateDevice {
                device_id,
                user_id,
                vlan,
                name,
                kind,
            } => {
                db.create_device_as(
                    identity.auth(),
                    device_id,
                    user_id,
                    *vlan,
                    Some(name.as_str()),
                    Some(kind.as_str()),
                )?;
                Ok(Applied::DeviceCreated(device_id.clone()))
            }
            Action::ReassignDevice {
                device,
                new_user_id,
            } => {
                let revoked = db.reassign_device_as(identity.auth(), device, new_user_id)?;
                Ok(Applied::DeviceReassigned(device.clone(), revoked))
            }
            Action::Revoke { device, reason } => {
                let revoked = db
                    .revoke_device_as(identity.auth(), device, *reason)
                    .map_err(|error| match error {
                        RevokeError::Forbidden => Error::Forbidden,
                        RevokeError::NotFound => Error::Missing,
                        RevokeError::Storage => Error::Storage,
                    })?;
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
    pub(crate) fn from_config(
        config: &Config,
        active_issuer: Option<&str>,
    ) -> std::result::Result<Arc<Self>, &'static str> {
        let settings = config
            .console
            .as_ref()
            .ok_or("missing console configuration")?;
        let origins = settings.origins.clone();
        let managed = settings
            .managed()
            .then(|| managed::Managed::new(settings))
            .transpose()?;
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
        if settings.managed() {
            add(
                "Browser console HTTPS",
                &settings.bind,
                "Managed operator accounts",
                Some(&settings.post_quantum),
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
        let (
            enrollment_ca_pem,
            enrollment_ca_der,
            enrollment_issuer,
            enrollment_url,
            enrollment_loopback_only,
        ) = if let Some(service) = &config.enrollment {
            let ca_pem = std::fs::read_to_string(&service.issuer_file).ok();
            let ca_der = CertificateDer::from_pem_file(&service.issuer_file)
                .ok()
                .map(|cert| cert.as_ref().to_vec());
            let issuer = Issuer::load(&service.issuer_file, &service.issuer_key_file)
                .ok()
                .filter(|loaded| active_issuer.is_none_or(|expected| loaded.id() == expected))
                .map(Arc::new);
            let first_bind = service.bind.first().copied();
            let loopback_only =
                !service.bind.is_empty() && service.bind.iter().all(|addr| addr.ip().is_loopback());
            let origin_host = origins.first().and_then(|origin| {
                let without_scheme = origin.strip_prefix("https://")?;
                Some(
                    without_scheme
                        .rsplit_once(':')
                        .map_or(without_scheme, |(h, _)| h)
                        .to_owned(),
                )
            });
            let enroll_url = first_bind.map(|addr| {
                let host = origin_host.unwrap_or_else(|| match addr.ip() {
                    IpAddr::V6(ip) => format!("[{ip}]"),
                    IpAddr::V4(ip) => ip.to_string(),
                });
                format!("https://{host}:{}/v1/enroll", addr.port())
            });
            (ca_pem, ca_der, issuer, enroll_url, loopback_only)
        } else {
            (None, None, None, None, false)
        };
        Ok(Arc::new(Self {
            origins,
            managed,
            database: config.database.clone(),
            sessions: Mutex::new(Sessions::default()),
            enrollment_issuer,
            enrollment_ca_der,
            system: ConsoleData {
                services,
                tls_approval: None,
                requires_tls_approval: config.require_tls_approval,
                issuer_ids: active_issuer.into_iter().map(str::to_owned).collect(),
                enrollment_ca_pem,
                enrollment_url,
                enrollment_loopback_only,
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
        client: Option<tls::Peer>,
        remote: IpAddr,
        resources: Resources,
    ) -> Response {
        let preferences = request_preferences(&request);
        self.dispatch(request, client, remote, resources, preferences)
            .await
            .unwrap_or_else(|error| error.response(preferences))
    }

    async fn dispatch(
        self: Arc<Self>,
        request: Request,
        client: Option<tls::Peer>,
        remote: IpAddr,
        resources: Resources,
        preferences: Preferences,
    ) -> Result<Response> {
        let origin = format!("https://{}", request.host);
        if !self.origins.contains(&origin)
            || client
                .as_ref()
                .is_some_and(|peer| peer.not_after <= UnixTime::now().as_secs())
            || (client.is_none() != self.managed.is_some())
            || (request.post && request.origin.as_deref() != Some(origin.as_str()))
        {
            return Err(Error::Forbidden);
        }
        match request.endpoint {
            Endpoint::Home => return Ok(Response::redirect(HOME)),
            Endpoint::Asset(asset) => {
                let (mime, bytes) = ui::asset(asset);
                return Ok(Response::asset(mime, bytes));
            }
            Endpoint::Preferences => return set_preferences(&request.query),
            Endpoint::EnrollPage => {
                if self.enrollment_issuer.is_none() {
                    return Err(Error::Missing);
                }
                return Ok(Response::html(200, ui::enroll_page(preferences)));
            }
            Endpoint::EnrollInfo => return self.enroll_info(&request.body, &resources).await,
            Endpoint::EnrollRedeem => return self.enroll_redeem(&request.body, &resources).await,
            Endpoint::Missing => return Err(Error::Missing),
            _ => {}
        }
        let peer = Peer {
            fingerprint: client.as_ref().map(|peer| peer.fingerprint),
            host: request.host.clone(),
            not_after: client.as_ref().map_or(u64::MAX, |peer| peer.not_after),
            remote,
        };
        let proof = request.session.map(|id| Proof {
            id,
            peer: peer.clone(),
        });
        if !request.post && matches!(request.endpoint, Endpoint::Login | Endpoint::LoginState) {
            let state_only = request.endpoint == Endpoint::LoginState;
            if state_only
                && (!request.query.empty()
                    || request
                        .origin
                        .as_ref()
                        .is_some_and(|value| value != &origin))
            {
                return Err(Error::Invalid);
            }
            let view = if state_only {
                LoginView::State
            } else {
                LoginView::Form
            };
            return self.login_page(proof.as_ref(), &peer, preferences, view);
        }

        if matches!(request.endpoint, Endpoint::Login | Endpoint::Passkey(_)) {
            // An old tab may now share a signed-in cookie. Check before reading
            // credentials and again if the page expired during verification.
            let recover = || self.login_recovery(request.endpoint, proof.as_ref());
            if let Some(response) = recover() {
                return Ok(response);
            }
            let current = proof.as_ref().ok_or(Error::Forbidden)?;
            let result = if let Endpoint::Passkey(route) = request.endpoint {
                self.passkey_action(route, current, &request.body, &resources)
                    .await
            } else {
                self.login(current, &request.body, &resources, preferences)
                    .await
            };
            if matches!(result, Err(Error::Forbidden)) {
                if let Some(response) = recover() {
                    return Ok(response);
                }
                if request.endpoint == Endpoint::Login {
                    // The browser may now hold a different pending session.
                    // Reject the old proof but offer the current form in place.
                    return self.login_page(
                        Some(current),
                        &peer,
                        preferences,
                        LoginView::StaleForm,
                    );
                }
            }
            return result;
        }
        let form = if request.post {
            self.checked_form(proof.as_ref().ok_or(Error::Forbidden)?, &request.body)?
        } else {
            Fields::default()
        };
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
        let verified = identity.clone();
        let current = self
            .read(&resources, move |store| {
                if verified.managed() {
                    Ok((Some(store.operator_account(verified.auth())?), None))
                } else {
                    Ok((None, Some(store.console_operator(verified.auth())?)))
                }
            })
            .await;
        let managed_account = match current {
            Ok((Some(account), _)) if account.access == identity.access => Some(account),
            Ok((None, Some(current)))
                if current.id == identity.operator.id && current.role == identity.operator.role =>
            {
                None
            }
            Ok(_) | Err(Error::Forbidden) => {
                self.sessions().forget(&proof);
                return Ok(Response::redirect(LOGIN).cookie(&proof.peer.host, "", Some(0)));
            }
            Err(error) => return Err(error),
        };
        if managed_account
            .as_ref()
            .is_some_and(|account| account.must_change_password)
            && !matches!(
                request.endpoint,
                Endpoint::Page(Page::Account) | Endpoint::Operator(http::OperatorRoute::Password)
            )
        {
            return Ok(Response::redirect(Page::Account.path()));
        }
        if let Endpoint::Operator(route) = request.endpoint {
            let account = managed_account.ok_or(Error::Forbidden)?;
            let return_page = match route {
                http::OperatorRoute::Password | http::OperatorRoute::RemovePasskey => {
                    Some(Page::Account)
                }
                _ if account.access.level() == OperatorLevel::Admin => Some(Page::Operators),
                _ => None,
            };
            let back = return_page.map(|page| BackTarget {
                page,
                query: Query::default(),
            });
            return Ok(
                match self
                    .operator_action(route, &proof, account, form, &resources)
                    .await
                {
                    Ok(response) => response,
                    Err(error) => error.response_to(preferences, back.as_ref()),
                },
            );
        }
        let csrf = hex(&csrf);
        let actor = Actor {
            id: &identity.operator.id,
            display_name: managed_account
                .as_ref()
                .map(|account| account.username.as_str()),
            access: identity.access,
            csrf: &csrf,
        };
        let context = |filters, notice, back, pagination| Context {
            actor: Actor { ..actor },
            filters,
            notice,
            configured_enrollment: !self.system.issuer_ids.is_empty(),
            enrollment_url: self.system.enrollment_url.as_deref(),
            enrollment_loopback_only: self.system.enrollment_loopback_only,
            preferences,
            managed_accounts: identity.managed(),
            back,
            pagination,
        };
        match request.endpoint {
            Endpoint::EnrollmentCa => {
                let pem = self
                    .system
                    .enrollment_ca_pem
                    .clone()
                    .ok_or(Error::Missing)?;
                Ok(Response::pem(pem))
            }
            Endpoint::Page(page) => {
                if !page.allows(identity.access) {
                    return Err(Error::Forbidden);
                }
                let mut query = Query::parse(page, &request.query)?;
                let back = BackTarget::field(&request.query)?;
                let view = match self
                    .page(page, query.clone(), identity.clone(), &resources)
                    .await
                {
                    Err(Error::Missing) if page == Page::Diagnostics && query.event.is_some() => {
                        query.event = None;
                        return Ok(Error::Missing
                            .response_to(preferences, Some(&BackTarget { page, query })));
                    }
                    result => result?,
                };
                query.snapshot = view.snapshot.or(query.snapshot);
                let pagination = query.pagination(page, view.has_next, back.as_ref());
                let notice = self
                    .sessions()
                    .notice(&proof, page, query.device.as_deref())
                    .map(|message| Notice {
                        message,
                        tone: Tone::Good,
                    });
                Ok(Response::html(
                    200,
                    pages::render(
                        page,
                        view.data,
                        &context(query.filters(), notice, back.as_ref(), pagination.as_ref()),
                    ),
                ))
            }
            Endpoint::Diagnostics => {
                if !Page::Diagnostics.allows(identity.access) {
                    return Err(Error::Forbidden);
                }
                if !form.only(&["csrf", "address", "nas", "limit", "page"]) {
                    return Err(Error::Invalid);
                }
                let address = form.get("address").ok_or(Error::Invalid)?.trim();
                // An empty NAS field keeps the unscoped search used before the
                // optional exact NAS filter existed.
                let nas = form
                    .get("nas")
                    .map(str::trim)
                    .filter(|nas| !nas.is_empty())
                    .map(str::to_owned);
                let nas_valid = nas.as_deref().is_none_or(valid_console_nas_id);
                let query = Query {
                    limit: Some(limit(form.get("limit"))?),
                    page: form.get("page").map(page_number).transpose()?,
                    nas: nas.clone(),
                    ..Query::default()
                };
                let switches = {
                    let reader = identity.clone();
                    self.read(&resources, move |db| {
                        db.console_access_switches(reader.auth())
                            .map_err(Error::from)
                    })
                    .await?
                };
                let parsed = address.parse().ok().filter(|_| address.len() <= 100);
                let (data, warning, pagination) = match parsed.filter(|_| nas_valid) {
                    Some(filter) => {
                        let reader = identity.clone();
                        let window = query.window();
                        let scope = nas.clone();
                        let results = self
                            .read(&resources, move |db| {
                                db.audit_search_page_for_nas_as(
                                    reader.auth(),
                                    filter,
                                    scope.as_deref(),
                                    window,
                                )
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
                                results: Some(results.data),
                                switches,
                            },
                            None,
                            query.pagination(Page::Diagnostics, results.has_next, None),
                        )
                    }
                    None => (
                        PageData::Diagnostics {
                            address: address.chars().take(100).collect(),
                            results: None,
                            switches,
                        },
                        Some(Notice {
                            message: if parsed.is_some() {
                                "Enter a valid switch or access point identifier."
                            } else {
                                "Enter a valid IPv4 or IPv6 address or a network-aligned prefix."
                            },
                            tone: Tone::Bad,
                        }),
                        None,
                    ),
                };
                Ok(Response::html(
                    if warning.is_some() { 400 } else { 200 },
                    pages::render(
                        Page::Diagnostics,
                        data,
                        &context(query.filters(), warning, None, pagination.as_ref()),
                    ),
                ))
            }
            Endpoint::NasPolicyReview => {
                let page = Page::Policies;
                page.require_change(identity.access)?;
                let back = BackTarget::change_source(page, &form)?;
                let (action, review) = match self
                    .read(&resources, {
                        let identity = identity.clone();
                        move |db| review_nas_policy(db, identity.auth(), &form)
                    })
                    .await
                {
                    Ok(review) => review,
                    Err(error) => return Ok(error.response_to(preferences, back.as_ref())),
                };
                let Some(confirmation) = self.sessions().review(&proof, action) else {
                    return Ok(Error::Storage.response_to(preferences, back.as_ref()));
                };
                let data = PageData::Review {
                    review,
                    confirmation: hex(&confirmation).to_string(),
                };
                Ok(Response::html(
                    200,
                    pages::render(
                        page,
                        data,
                        &context(Filters::default(), None, back.as_ref(), None),
                    ),
                ))
            }
            Endpoint::Review(page) => {
                page.require_change(identity.access)?;
                let back = BackTarget::change_source(page, &form)?;
                let (action, review) =
                    match self.review(page, form, identity.clone(), &resources).await {
                        Ok(review) => review,
                        Err(error) => return Ok(error.response_to(preferences, back.as_ref())),
                    };
                let Some(confirmation) = self.sessions().review(&proof, action) else {
                    return Ok(Error::Storage.response_to(preferences, back.as_ref()));
                };
                let data = PageData::Review {
                    review,
                    confirmation: hex(&confirmation).to_string(),
                };
                Ok(Response::html(
                    200,
                    pages::render(
                        page,
                        data,
                        &context(Filters::default(), None, back.as_ref(), None),
                    ),
                ))
            }
            Endpoint::Apply(_) | Endpoint::DeviceProfile | Endpoint::Inventory(_) => {
                let page = match request.endpoint {
                    Endpoint::Apply(page) => page,
                    _ => Page::Devices,
                };
                page.require_change(identity.access)?;
                let back = BackTarget::change_source(page, &form)?;
                let action = match request.endpoint {
                    Endpoint::DeviceProfile => device_profile_action(&form)?,
                    Endpoint::Inventory(route) => inventory_action(route, &form)?,
                    Endpoint::Apply(_) => {
                        if !form.only(&["csrf", "confirmation", "back"]) {
                            return Err(Error::Invalid);
                        }
                        let confirmation = form
                            .get("confirmation")
                            .and_then(|value| hex32(value.as_bytes()))
                            .ok_or(Error::Invalid)?;
                        let Some(action) = self.sessions().consume(&proof, page, &confirmation)
                        else {
                            return Ok(Error::Conflict.response_to(preferences, back.as_ref()));
                        };
                        action
                    }
                    _ => return Err(Error::Invalid),
                };
                let (reply, result) = oneshot::channel();
                if resources
                    .writer
                    .try_send(https::Job::Console(Job {
                        console: self.clone(),
                        transport: resources.transport.clone(),
                        proof: proof.clone(),
                        action,
                        reply,
                    }))
                    .is_err()
                {
                    return Ok(Error::Storage.response_to(preferences, back.as_ref()));
                }
                let applied = timeout(https::LIMIT, result)
                    .await
                    .map_err(|_| Error::Storage)
                    .and_then(|result| result.map_err(|_| Error::Storage))
                    .and_then(|result| result);
                match applied {
                    Err(error) => Ok(error.response_to(preferences, back.as_ref())),
                    Ok(Applied::DeviceProfile(device)) => Ok(self.redirect_after_change(
                        &proof,
                        page,
                        device,
                        "Device name and type saved.",
                        back,
                    )),
                    Ok(Applied::UserCreated) => {
                        self.sessions().set_notice(
                            &proof,
                            Page::Owners,
                            String::new(),
                            "Owner created.",
                        );
                        Ok(Response::redirect(Page::Owners.path().to_owned()))
                    }
                    Ok(Applied::UserProfileUpdated(owner_id)) => {
                        self.sessions().set_notice(
                            &proof,
                            Page::Owners,
                            String::new(),
                            "Owner profile saved.",
                        );
                        let target = pages::url(Page::Owners, &[("owner", &owner_id)]);
                        Ok(Response::redirect(target))
                    }
                    Ok(Applied::UserStatus(active)) => {
                        let message = if active {
                            "Owner enabled."
                        } else {
                            "Owner disabled."
                        };
                        self.sessions()
                            .set_notice(&proof, Page::Owners, String::new(), message);
                        Ok(Response::redirect(Page::Owners.path().to_owned()))
                    }
                    Ok(Applied::DeviceCreated(device)) => Ok(self.redirect_after_change(
                        &proof,
                        Page::Devices,
                        device,
                        "Device provisioned.",
                        None,
                    )),
                    Ok(Applied::DeviceReassigned(device, revoked)) => {
                        let message = if revoked > 0 {
                            "Device reassigned. Previous owner's active certificates were revoked."
                        } else {
                            "Device reassigned to the new owner."
                        };
                        Ok(
                            self.redirect_after_change(
                                &proof,
                                Page::Devices,
                                device,
                                message,
                                None,
                            ),
                        )
                    }
                    Ok(Applied::Policy(device, rollback)) => {
                        let message = if rollback {
                            "Earlier VLAN restored as a new revision. Existing sessions may retain earlier settings."
                        } else {
                            "Policy revision committed. Existing sessions may retain earlier settings."
                        };
                        Ok(self.redirect_after_change(&proof, page, device, message, back))
                    }
                    Ok(Applied::NasPolicy(device, change)) => {
                        let message = match change {
                            NasPolicyChange::Set(_) => {
                                "Per-NAS VLAN override committed. It applies on the next full authentication through that NAS."
                            }
                            NasPolicyChange::Clear => {
                                "Per-NAS VLAN override cleared. That NAS falls back to the device policy on the next full authentication."
                            }
                            NasPolicyChange::Rollback(_) => {
                                "Earlier per-NAS VLAN restored as a new revision. It applies on the next full authentication through that NAS."
                            }
                        };
                        Ok(self.redirect_after_change(&proof, page, device, message, back))
                    }
                    Ok(Applied::Revoke(device, revoked)) => {
                        let message = if revoked.changed {
                            "Revocation committed. Check independent NAS and endpoint evidence below."
                        } else {
                            "This device was already revoked."
                        };
                        Ok(self.redirect_after_change(&proof, page, device, message, back))
                    }
                    Ok(Applied::Invite {
                        device,
                        token,
                        ttl_secs,
                        self_service,
                        replaced_revoked,
                    }) => {
                        let data = PageData::InvitationIssued {
                            device,
                            token: hex(&token),
                            ttl_secs: ttl_secs.into(),
                            self_service,
                            replaced_revoked,
                            console_origin: origin.clone(),
                        };
                        Ok(Response::html(
                            200,
                            pages::render(
                                page,
                                data,
                                &context(Filters::default(), None, back.as_ref(), None),
                            ),
                        ))
                    }
                }
            }
            _ => Err(Error::Missing),
        }
    }

    async fn enroll_info(&self, body: &[u8], resources: &Resources) -> Result<Response> {
        if self.enrollment_issuer.is_none() {
            return Err(Error::Missing);
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Req {
            token: Zeroizing<String>,
        }
        let req: Req = serde_json::from_slice(body).map_err(|_| Error::Invalid)?;
        let Some(token) = hex32(req.token.trim().as_bytes()) else {
            return Ok(Response::json(
                403,
                &serde_json::json!({ "error": "invalid_or_expired" }),
            ));
        };
        let token = Zeroizing::new(token);
        let lookup = self
            .read(resources, move |db| {
                db.lookup_self_enrollment(&token).map_err(|err| match err {
                    EnrollmentError::Forbidden => Error::Forbidden,
                    EnrollmentError::Storage => Error::Storage,
                })
            })
            .await;
        match lookup {
            Ok(info) => Ok(Response::json(
                200,
                &serde_json::json!({
                    "device_id": info.device_id,
                    "display_name": info.display_name,
                    "device_type": info.device_type,
                    "owner_username": info.owner_username,
                    "owner_kind": info.owner_kind.as_str(),
                    "owner_department": info.owner_department,
                    "owner_expires_at": info.owner_expires_at,
                    "vlan": info.vlan,
                    "expires_at": info.expires_at,
                }),
            )),
            Err(Error::Forbidden) => Ok(Response::json(
                403,
                &serde_json::json!({ "error": "invalid_or_expired" }),
            )),
            Err(err) => Err(err),
        }
    }

    async fn enroll_redeem(&self, body: &[u8], resources: &Resources) -> Result<Response> {
        let Some(issuer) = self.enrollment_issuer.clone() else {
            return Err(Error::Missing);
        };
        let Some(ca_der) = self.enrollment_ca_der.as_ref() else {
            return Err(Error::Missing);
        };
        let Some(ca_pem) = self.system.enrollment_ca_pem.as_deref() else {
            return Err(Error::Missing);
        };
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Req {
            token: Zeroizing<String>,
            csr_der_b64: String,
        }
        let req: Req = serde_json::from_slice(body).map_err(|_| Error::Invalid)?;
        let Some(token) = hex32(req.token.trim().as_bytes()) else {
            return Ok(Response::json(
                403,
                &serde_json::json!({ "error": "denied" }),
            ));
        };
        let csr_der = base64::engine::general_purpose::STANDARD
            .decode(req.csr_der_b64.trim())
            .map_err(|_| Error::Invalid)?;
        if csr_der.is_empty() || csr_der.len() > 8192 {
            return Err(Error::Invalid);
        }
        let (reply, result) = oneshot::channel();
        if resources
            .writer
            .try_send(https::Job::SelfEnroll(SelfEnrollJob {
                issuer,
                token: Zeroizing::new(token),
                csr_der,
                reply,
            }))
            .is_err()
        {
            return Err(Error::Storage);
        }
        let issued = timeout(https::LIMIT, result)
            .await
            .map_err(|_| Error::Storage)
            .and_then(|res| res.map_err(|_| Error::Storage))
            .and_then(|res| res);
        match issued {
            Ok((cert_der, info)) => {
                let cert_b64 = base64::engine::general_purpose::STANDARD.encode(&cert_der);
                let ca_b64 = base64::engine::general_purpose::STANDARD.encode(ca_der);
                let mut cert_pem = String::from("-----BEGIN CERTIFICATE-----\n");
                for chunk in cert_b64.as_bytes().chunks(64) {
                    if let Ok(line) = std::str::from_utf8(chunk) {
                        cert_pem.push_str(line);
                        cert_pem.push('\n');
                    }
                }
                cert_pem.push_str("-----END CERTIFICATE-----\n");
                Ok(Response::json(
                    200,
                    &serde_json::json!({
                        "cert_der_b64": cert_b64,
                        "cert_pem": cert_pem,
                        "ca_der_b64": ca_b64,
                        "ca_pem": ca_pem,
                        "device_id": info.device_id,
                        "display_name": info.display_name,
                        "owner_username": info.owner_username,
                        "vlan": info.vlan,
                    }),
                ))
            }
            Err(Error::Forbidden) => Ok(Response::json(
                403,
                &serde_json::json!({ "error": "denied" }),
            )),
            Err(err) => Err(err),
        }
    }

    fn redirect_after_change(
        &self,
        proof: &Proof,
        page: Page,
        device: String,
        message: &'static str,
        source: Option<BackTarget>,
    ) -> Response {
        let mut query = source.map(|target| target.query).unwrap_or_default();
        if query.device.as_deref() != Some(&device) {
            query.page = None;
        }
        query.device = Some(device.clone());
        let location = query.filters().href(page, &[]);
        self.sessions().set_notice(proof, page, device, message);
        Response::redirect(location)
    }

    fn checked_form(&self, proof: &Proof, body: &[u8]) -> Result<Fields> {
        let form = Fields::decode(body).ok_or(Error::Invalid)?;
        let csrf = form
            .get("csrf")
            .and_then(|value| hex32(value.as_bytes()))
            .ok_or(Error::Forbidden)?;
        if !self.sessions().csrf(proof, &csrf) {
            return Err(Error::Forbidden);
        }
        Ok(form)
    }

    fn login_recovery(&self, endpoint: Endpoint, proof: Option<&Proof>) -> Option<Response> {
        if !matches!(
            endpoint,
            Endpoint::Login
                | Endpoint::Passkey(PasskeyRoute::LoginBegin | PasskeyRoute::LoginFinish)
        ) {
            return None;
        }
        let (location, login) = match self.sessions().login_state(proof) {
            LoginState::SignedIn => (HOME, "authenticated"),
            LoginState::Expired => (LOGIN, "expired"),
            LoginState::Pending => return None,
        };
        Some(if endpoint == Endpoint::Login {
            Response::redirect(location)
        } else {
            Response::json(409, &serde_json::json!({ "login": login }))
        })
    }

    fn login_page(
        &self,
        proof: Option<&Proof>,
        peer: &Peer,
        preferences: Preferences,
        view: LoginView,
    ) -> Result<Response> {
        let state_only = matches!(view, LoginView::State);
        let page = {
            let mut sessions = self.sessions();
            if sessions.login_state(proof) == LoginState::SignedIn {
                return Ok(if state_only {
                    Response::json(200, &serde_json::json!({ "signed_in": true }))
                } else {
                    Response::redirect(HOME)
                });
            }
            sessions.bootstrap(proof, peer).ok_or(Error::Storage)?
        };
        let csrf = hex(&page.csrf);
        let response = if state_only {
            Response::json(
                200,
                &serde_json::json!({
                    "signed_in": false,
                    "csrf": csrf.as_str(),
                    "expires_in_ms": page.remaining.as_millis().max(1),
                }),
            )
        } else {
            let warning = matches!(view, LoginView::StaleForm)
                .then_some("This sign-in form changed. Please sign in again.");
            let html = if let Some(managed) = &self.managed {
                ui::managed_login(&csrf, warning, preferences, managed.passkeys.is_some())
            } else {
                ui::login(&csrf, warning, preferences)
            };
            Response::html(if warning.is_some() { 403 } else { 200 }, html)
        };
        Ok(match page.new_id {
            Some(id) => response.cookie(&peer.host, &hex(&id), None),
            None => response,
        })
    }

    async fn login(
        self: &Arc<Self>,
        proof: &Proof,
        body: &[u8],
        resources: &Resources,
        preferences: Preferences,
    ) -> Result<Response> {
        let form = self.checked_form(proof, body)?;
        if self.managed.is_some() {
            return self
                .login_managed(proof, form, resources, preferences)
                .await;
        }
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
                ui::login(
                    csrf,
                    Some("That operator token could not sign in."),
                    preferences,
                ),
            )
        };
        let Some(token) = token else {
            return Ok(invalid());
        };
        let credential = token.clone();
        match self
            .read(resources, move |db| Ok(db.console_operator(&*credential)?))
            .await
        {
            Ok(operator) => {
                let id = self
                    .sessions()
                    .authenticate(proof, Identity::legacy(token, operator))
                    .ok_or(Error::Forbidden)?;
                Ok(Response::redirect(HOME).cookie(&proof.peer.host, &hex(&id), None))
            }
            Err(Error::Forbidden) => Ok(invalid()),
            Err(error) => Err(error),
        }
    }

    async fn page(
        &self,
        page: Page,
        query: Query,
        identity: Identity,
        resources: &Resources,
    ) -> Result<PageView> {
        let mut system = (page == Page::System).then(|| self.system.clone());
        let passkeys_enabled = self
            .managed
            .as_ref()
            .is_some_and(|managed| managed.passkeys.is_some());
        self.read(resources, move |db| {
            let device = query.device.as_deref();
            let window = query.window();
            let device_choices = || -> Result<_> {
                let mut choices = db.console_devices_page(
                    identity.auth(),
                    None,
                    None,
                    ConsolePage {
                        limit: 50,
                        offset: 0,
                    },
                )?;
                // Keep the current device visible even when it sorts beyond the suggestions.
                if let Some(id) = device
                    && choices.has_next
                    && !choices.data.iter().any(|item| item.id == id)
                {
                    choices
                        .data
                        .extend(db.console_devices(identity.auth(), None, Some(id), 1)?);
                }
                Ok(choices)
            };
            Ok(match page {
                Page::Overview => {
                    let overview = db.console_overview(identity.auth(), window.limit)?;
                    let summary = identity
                        .access
                        .allows(OperatorCapability::Diagnostics)
                        .then(|| {
                            db.console_access_summary(
                                identity.auth(),
                                Query::default().access_filter(),
                            )
                        })
                        .transpose()?;
                    let switches = if summary.is_some() {
                        db.console_access_switches(identity.auth())?
                    } else {
                        Vec::new()
                    };
                    PageView::plain(PageData::Overview {
                        overview,
                        summary,
                        switches,
                    })
                }
                Page::Owners => {
                    let kind_filter = query.kind.as_deref().and_then(radix_store::UserKind::parse);
                    let rows = db.console_users_filtered_page(
                        identity.auth(),
                        query.q.as_deref(),
                        kind_filter,
                        window,
                    )?;
                    let (selected, devices) = if let Some(owner_id) = query.owner.as_deref() {
                        let owner = db
                            .console_user_detail(identity.auth(), owner_id)?
                            .ok_or(Error::Missing)?;
                        let owned = db
                            .console_owner_devices_page(
                                identity.auth(),
                                owner_id,
                                ConsolePage {
                                    limit: 100,
                                    offset: 0,
                                },
                            )?
                            .data;
                        (Some(owner), owned)
                    } else {
                        (None, Vec::new())
                    };
                    PageView::paged(rows, |rows| PageData::Owners {
                        rows,
                        selected,
                        devices,
                    })
                }
                Page::Devices => {
                    let rows = if query.status.as_deref() == Some("attention") {
                        db.console_devices_attention_page(
                            identity.auth(),
                            query.q.as_deref(),
                            window,
                        )?
                    } else {
                        db.console_devices_page(identity.auth(), query.q.as_deref(), None, window)?
                    };
                    let selected = if let Some(id) = device {
                        Some(
                            db.console_devices(identity.auth(), None, Some(id), 1)?
                                .pop()
                                .ok_or(Error::Missing)?,
                        )
                    } else {
                        None
                    };
                    let access = device
                        .filter(|_| identity.access.allows(OperatorCapability::Diagnostics))
                        .map(|id| db.console_device_access(identity.auth(), id))
                        .transpose()?
                        .map(Box::new);
                    let latest_session = if let Some(event) =
                        access.as_deref().and_then(|a| a.latest_session.as_ref())
                    {
                        db.console_sessions(
                            identity.auth(),
                            ConsoleSessionFilter {
                                device,
                                trace_id: Some(event.trace_id),
                                ..ConsoleSessionFilter::default()
                            },
                            1,
                        )?
                        .pop()
                        .map(Box::new)
                    } else {
                        None
                    };
                    let users = if identity.access.level() == OperatorLevel::Admin {
                        db.console_users_page(
                            identity.auth(),
                            None,
                            ConsolePage {
                                limit: 100,
                                offset: 0,
                            },
                        )?
                        .data
                    } else {
                        Vec::new()
                    };
                    PageView::paged(rows, |rows| PageData::Devices {
                        rows,
                        users,
                        selected,
                        access,
                        latest_session,
                    })
                }
                Page::Sessions => {
                    let rows = db.console_sessions_page(
                        identity.auth(),
                        ConsoleSessionFilter {
                            query: query.q.as_deref(),
                            device,
                            nas: query.nas.as_deref(),
                            open: query.open.as_deref().map(|state| state == "open"),
                            transport: query.transport.as_deref(),
                            trace_id: None,
                        },
                        window,
                    )?;
                    let selected = if let Some(id) = query.session {
                        Some(
                            db.console_sessions(
                                identity.auth(),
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
                    let current = selected
                        .as_ref()
                        .map(|s| s.device_id.as_str())
                        .or(device)
                        .map(|id| db.console_devices(identity.auth(), None, Some(id), 1))
                        .transpose()?
                        .and_then(|mut devices| devices.pop())
                        .map(Box::new);
                    PageView::paged(rows, |rows| PageData::Sessions {
                        rows,
                        selected,
                        current,
                    })
                }
                Page::Network => {
                    let switches = db.console_nas_ids(identity.auth())?;
                    PageView::paged(
                        db.console_nas_page(identity.auth(), query.nas.as_deref(), window)?,
                        |rows| PageData::Network { rows, switches },
                    )
                }
                Page::Credentials => {
                    let choices = device_choices()?;
                    PageView::paged(
                        db.console_enrollment_page(identity.auth(), device, window)?,
                        |enrollment| PageData::Credentials {
                            enrollment,
                            choices,
                        },
                    )
                }
                Page::Policies => {
                    let choices = device_choices()?;
                    match device {
                        Some(id)
                            if choices.data.iter().any(|d| {
                                d.id == id && (!d.active || !d.owner_active || d.vlan.is_none())
                            }) =>
                        {
                            PageView::plain(PageData::Policies {
                                policy: None,
                                choices,
                                nas_policies: None,
                                nas_history: Vec::new(),
                                nas_history_truncated: false,
                            })
                        }
                        Some(id) => {
                            let nas_filter = query.nas.as_deref();
                            if nas_filter.is_some_and(|nas| {
                                nas.len() > 64
                                    || !nas
                                        .bytes()
                                        .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
                            }) {
                                return Err(Error::Invalid);
                            }
                            let nas_policies = db.search_nas_policies_for_device_as(
                                identity.auth(),
                                id,
                                nas_filter,
                                100,
                            )?;
                            let history_offset = (query.history_page.unwrap_or(1) - 1)
                                * u32::from(NAS_HISTORY_PAGE_SIZE);
                            let nas_history = db.nas_policy_history_page_for_device_as(
                                identity.auth(),
                                id,
                                nas_filter,
                                NAS_HISTORY_PAGE_SIZE,
                                history_offset,
                            )?;
                            let nas_history_truncated = nas_history.truncated;
                            let nas_history = nas_history.entries;
                            PageView::paged(
                                db.console_policy_page(identity.auth(), id, window)?,
                                |policy| PageData::Policies {
                                    policy: Some(policy),
                                    choices,
                                    nas_policies: Some(nas_policies),
                                    nas_history,
                                    nas_history_truncated,
                                },
                            )
                        }
                        None => PageView::plain(PageData::Policies {
                            policy: None,
                            choices,
                            nas_policies: None,
                            nas_history: Vec::new(),
                            nas_history_truncated: false,
                        }),
                    }
                }
                Page::Enforcement => {
                    let choices = device_choices()?;
                    if device.is_some_and(|id| !choices.data.iter().any(|item| item.id == id)) {
                        return Err(Error::Missing);
                    }
                    PageView::paged(
                        db.console_enforcement_page(identity.auth(), device, window)?,
                        |evidence| PageData::Enforcement {
                            evidence: Box::new(evidence),
                            choices,
                        },
                    )
                }
                Page::Diagnostics => {
                    let filter = query.access_filter();
                    let (rows, summary) =
                        db.console_access_records(identity.auth(), filter, window)?;
                    let selected = query
                        .event
                        .map(|id| {
                            db.console_access_event(identity.auth(), id)?
                                .ok_or(Error::Missing)
                        })
                        .transpose()?;
                    let switches = db.console_access_switches(identity.auth())?;
                    PageView::paged(rows, |rows| PageData::AccessRecords {
                        rows,
                        selected,
                        switches,
                        summary,
                    })
                }
                Page::Audit => {
                    let (rows, snapshot) = db.console_audit_page_in_range(
                        identity.auth(),
                        query.action.as_deref(),
                        query.q.as_deref(),
                        query.audit_time_range(),
                        window,
                        query.snapshot,
                    )?;
                    let mut view = PageView::paged(rows, PageData::Audit);
                    view.snapshot = Some(snapshot).filter(|id| *id > 0);
                    view
                }
                Page::Operators => {
                    if !identity.managed() {
                        return Err(Error::Forbidden);
                    }
                    PageView::paged(
                        db.list_operators_page(identity.auth(), window)?,
                        |accounts| PageData::Operators { accounts },
                    )
                }
                Page::Account => {
                    let account = db.operator_account(identity.auth())?;
                    let passkeys = if account.must_change_password {
                        Vec::new()
                    } else {
                        db.operator_passkeys(&account.id)?
                    };
                    PageView::plain(PageData::Account {
                        account,
                        passkeys,
                        passkeys_enabled,
                    })
                }
                Page::System => {
                    db.console_operator(identity.auth())?;
                    let mut data = system.take().ok_or(Error::Storage)?;
                    data.tls_approval = db
                        .approved_tls()
                        .map_err(|_| Error::Storage)?
                        .map(|approval| approval.version);
                    PageView::plain(PageData::System(data))
                }
            })
        })
        .await
    }

    async fn review(
        &self,
        page: Page,
        form: Fields,
        identity: Identity,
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
                Page::Policies => review_policy(db, identity.auth(), device, &form),
                Page::Credentials => {
                    if !form.only(&[
                        "csrf",
                        "device",
                        "mode",
                        "csr_sha256",
                        "ttl_secs",
                        "allow_expired",
                        "back",
                    ]) {
                        return Err(Error::Invalid);
                    }
                    let allow_expired = match form.get("allow_expired") {
                        None => false,
                        Some("on") => true,
                        Some(_) => return Err(Error::Invalid),
                    };
                    let mode = match form.get("mode") {
                        Some("ticket") => "ticket",
                        Some("replace") => "replace",
                        Some("csr") | None => "csr",
                        Some(_) => return Err(Error::Invalid),
                    };
                    if mode == "replace" {
                        if !identity.access.allows(OperatorCapability::RevokeDevice) {
                            return Err(Error::Forbidden);
                        }
                        if allow_expired
                            || form.get("csr_sha256").is_some_and(|v| !v.trim().is_empty())
                        {
                            return Err(Error::Invalid);
                        }
                        let ttl_secs: u32 = form
                            .get("ttl_secs")
                            .and_then(|value| value.parse().ok())
                            .filter(|ttl| (1..=3600).contains(ttl))
                            .ok_or(Error::Invalid)?;
                        db.console_policy(identity.auth(), &device, 1)?;
                        let record = db
                            .console_devices(identity.auth(), None, Some(&device), 1)?
                            .pop()
                            .ok_or(Error::Missing)?;
                        if !can_replace_credentials(&record) {
                            return Err(Error::RenewalUnavailable);
                        }
                        let review = Review::ReplaceCredential {
                            device: record,
                            ttl_secs: ttl_secs.into(),
                        };
                        return Ok((Action::ReplaceCredential { device, ttl_secs }, review));
                    }
                    let ticket_mode = mode == "ticket";
                    let digest = if ticket_mode {
                        if form.get("csr_sha256").is_some_and(|v| !v.trim().is_empty()) {
                            return Err(Error::Invalid);
                        }
                        None
                    } else {
                        Some(
                            crate::issuer::csr_sha256_from_pem_or_hex(
                                form.get("csr_sha256").unwrap_or(""),
                            )
                            .map_err(Error::CsrInvalid)?,
                        )
                    };
                    let ttl_secs: u32 = form
                        .get("ttl_secs")
                        .and_then(|value| value.parse().ok())
                        .filter(|ttl| (1..=3600).contains(ttl))
                        .ok_or(Error::Invalid)?;
                    db.console_policy(identity.auth(), &device, 1)?;
                    let record = db
                        .console_devices(identity.auth(), None, Some(&device), 1)?
                        .pop()
                        .ok_or(Error::Missing)?;
                    let (renewal, recovery) = if can_invite(&record) {
                        if allow_expired {
                            return Err(Error::RenewalUnavailable);
                        }
                        if ticket_mode && record.credential_count > 0 {
                            return Err(Error::RenewalUnavailable);
                        }
                        (record.credential_count > 0, false)
                    } else if allow_expired && can_invite_recovery(&record) {
                        (false, true)
                    } else {
                        return Err(Error::RenewalUnavailable);
                    };
                    let review = Review::Invitation {
                        device: record,
                        csr_sha256: digest.as_ref().map(|d| hex(d).to_string()),
                        ttl_secs: ttl_secs.into(),
                        renewal,
                        recovery,
                    };
                    Ok((
                        Action::Invite {
                            device,
                            digest,
                            ttl_secs,
                            renewal,
                            recovery,
                        },
                        review,
                    ))
                }
                Page::Enforcement => {
                    if !form.only(&["csrf", "device", "reason", "back"]) {
                        return Err(Error::Invalid);
                    }
                    let reason = match form.get("reason") {
                        Some("lost") => RevocationReason::Lost,
                        Some("compromised") => RevocationReason::Compromised,
                        Some("retired") => RevocationReason::Retired,
                        _ => return Err(Error::Invalid),
                    };
                    let record = db
                        .console_devices(identity.auth(), None, Some(&device), 1)?
                        .pop()
                        .ok_or(Error::Missing)?;
                    let review = Review::Revocation {
                        device: record,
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

// Renewal requires an existing credential strictly before expiry, even
// though authentication accepts the final second. Never downgrade to enrollment.
fn can_invite(device: &radix_store::ConsoleDevice) -> bool {
    device.active
        && device.owner_active
        && device.policy_version.is_some()
        && (device.credential_count == 0
            || device
                .usable_until
                .is_some_and(|expiry| expiry > device.checked_at))
}

fn can_invite_recovery(device: &radix_store::ConsoleDevice) -> bool {
    device.active
        && device.owner_active
        && device.policy_version.is_some()
        && device.credential_count > 0
        && device.usable_credentials == 0
        && device.pending_credentials == 0
        && device.unpinned_credentials == 0
        && device.revoked_credentials == 0
        && device.expired_credentials > 0
}

pub(super) fn can_prepare_invitation(device: &radix_store::ConsoleDevice) -> bool {
    can_invite(device) || can_invite_recovery(device)
}

pub(super) fn can_replace_credentials(device: &radix_store::ConsoleDevice) -> bool {
    device.active && device.owner_active && device.vlan.is_some() && device.credential_count > 0
}

fn review_policy(
    db: &Store,
    auth: OperatorAuth<'_>,
    device: String,
    form: &Fields,
) -> Result<(Action, Review)> {
    if !form.only(&[
        "csrf",
        "device",
        "expected_version",
        "vlan",
        "restore_version",
        "back",
    ]) {
        return Err(Error::Invalid);
    }
    let expected_version = form
        .get("expected_version")
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|version| *version > 0)
        .ok_or(Error::Invalid)?;
    let (action, restore_version) = match (form.get("vlan"), form.get("restore_version")) {
        (Some(value), None) => {
            let vlan = value
                .parse::<u16>()
                .ok()
                .filter(|vlan| (1..=4094).contains(vlan))
                .ok_or(Error::Invalid)?;
            (PolicyAction::Set(vlan), None)
        }
        (None, Some(value)) => {
            let version = value
                .parse::<i64>()
                .ok()
                .filter(|version| (1..expected_version).contains(version))
                .ok_or(Error::Invalid)?;
            (PolicyAction::Rollback(version), Some(version))
        }
        _ => return Err(Error::Invalid),
    };
    let (current, proposed_vlan) =
        db.preview_policy_change_as(auth, &device, expected_version, action)?;
    let review = Review::Policy {
        device: db
            .console_devices(auth, None, Some(&device), 1)?
            .pop()
            .ok_or(Error::Missing)?,
        expected_version,
        current_vlan: current.vlan,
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

fn valid_console_nas_id(nas_id: &str) -> bool {
    !nas_id.is_empty()
        && nas_id.len() <= 64
        && nas_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

fn review_nas_policy(
    db: &Store,
    auth: OperatorAuth<'_>,
    form: &Fields,
) -> Result<(Action, Review)> {
    if !form.only(&[
        "csrf",
        "device",
        "nas",
        "expected_version",
        "vlan",
        "operation",
        "restore_version",
        "back",
    ]) {
        return Err(Error::Invalid);
    }
    let device = field_id(form.get("device"))?
        .filter(|device| !device.is_empty())
        .ok_or(Error::Invalid)?
        .to_owned();
    let nas_id = form
        .get("nas")
        .filter(|nas| valid_console_nas_id(nas))
        .ok_or(Error::Invalid)?
        .to_owned();
    let expected_version = form
        .get("expected_version")
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|version| *version >= 0)
        .ok_or(Error::Invalid)?;
    let change = match (form.get("operation"), form.get("vlan")) {
        (None | Some("set"), Some(value)) => NasPolicyChange::Set(
            value
                .parse::<u16>()
                .ok()
                .filter(|vlan| (1..=4094).contains(vlan))
                .ok_or(Error::Invalid)?,
        ),
        (Some("clear"), None) if expected_version > 0 => NasPolicyChange::Clear,
        (Some("rollback"), None) => NasPolicyChange::Rollback(
            form.get("restore_version")
                .and_then(|value| value.parse::<i64>().ok())
                .filter(|version| *version > 0)
                .ok_or(Error::Invalid)?,
        ),
        _ => return Err(Error::Invalid),
    };
    if form.get("restore_version").is_some() && !matches!(change, NasPolicyChange::Rollback(_)) {
        return Err(Error::Invalid);
    }
    let record = db
        .console_devices(auth, None, Some(&device), 1)?
        .pop()
        .ok_or(Error::Missing)?;
    if !record.active || !record.owner_active {
        return Err(Error::Conflict);
    }
    let global_vlan = record.vlan.ok_or(Error::Conflict)?;
    let nas_enabled = db
        .console_nas(auth, Some(nas_id.as_str()), 1)?
        .into_iter()
        .find(|nas| nas.id == nas_id)
        .map(|nas| nas.enabled)
        .ok_or(Error::Conflict)?;
    let current = db.nas_policy_for_device_as(auth, &nas_id, &device)?;
    match (change, current) {
        (NasPolicyChange::Set(_), None) if expected_version != 0 => return Err(Error::Conflict),
        (NasPolicyChange::Set(_), Some(active)) if active.version != expected_version => {
            return Err(Error::Conflict);
        }
        (NasPolicyChange::Clear, None) => return Err(Error::Conflict),
        (NasPolicyChange::Clear, Some(active)) if active.version != expected_version => {
            return Err(Error::Conflict);
        }
        (NasPolicyChange::Rollback(restore_version), current) => {
            match current {
                Some(active)
                    if active.version != expected_version || restore_version >= active.version =>
                {
                    return Err(Error::Conflict);
                }
                None if expected_version != 0 => return Err(Error::Conflict),
                _ => {}
            }
            let recorded =
                db.nas_policy_revision_recorded_as(auth, &nas_id, &device, restore_version)?;
            if !recorded {
                return Err(Error::Conflict);
            }
        }
        _ => {}
    }
    let review = Review::NasPolicy {
        device: record,
        nas_id: nas_id.clone(),
        nas_enabled,
        expected_version,
        current,
        global_vlan,
        change,
    };
    Ok((
        Action::NasPolicy {
            device,
            nas_id,
            expected_version,
            change,
        },
        review,
    ))
}

fn device_profile_action(form: &Fields) -> Result<Action> {
    if !form.only(&["csrf", "device", "version", "name", "kind", "back"]) {
        return Err(Error::Invalid);
    }
    let device = field_id(form.get("device"))?.ok_or(Error::Invalid)?;
    let version = form
        .get("version")
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|version| *version >= 0)
        .ok_or(Error::Invalid)?;
    Ok(Action::DeviceProfile {
        device: device.to_owned(),
        version,
        name: form.get("name").ok_or(Error::Invalid)?.to_owned(),
        kind: form.get("kind").ok_or(Error::Invalid)?.to_owned(),
    })
}

fn parse_owner_kind(raw: Option<&str>) -> Result<radix_store::UserKind> {
    match raw.map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(radix_store::UserKind::Employee),
        Some(v) => radix_store::UserKind::parse(v).ok_or(Error::Invalid),
    }
}

fn optional_trimmed(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

fn parse_owner_expiry(expires_in: Option<&str>, expires_at: Option<&str>) -> Result<Option<i64>> {
    if let Some(raw) = expires_in.map(str::trim).filter(|v| !v.is_empty()) {
        return match raw {
            "none" => Ok(None),
            "keep" => expires_at
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(|v| {
                    v.parse::<i64>()
                        .ok()
                        .filter(|ts| *ts > 0)
                        .ok_or(Error::Invalid)
                })
                .transpose(),
            secs_str => {
                let secs: u64 = secs_str.parse().map_err(|_| Error::Invalid)?;
                if !(60..=365 * 86_400).contains(&secs) {
                    return Err(Error::Invalid);
                }
                let now = UnixTime::now().as_secs();
                Ok(Some((now + secs) as i64))
            }
        };
    }
    expires_at
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|v| {
            v.parse::<i64>()
                .ok()
                .filter(|ts| *ts > 0)
                .ok_or(Error::Invalid)
        })
        .transpose()
}

fn inventory_action(route: InventoryRoute, form: &Fields) -> Result<Action> {
    match route {
        InventoryRoute::CreateUser => {
            if !form.only(&[
                "csrf",
                "user_id",
                "username",
                "kind",
                "department",
                "contact",
                "expires_in_secs",
                "expires_at",
            ]) {
                return Err(Error::Invalid);
            }
            let user_id = form
                .get("user_id")
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or(Error::Invalid)?
                .to_owned();
            let username = form
                .get("username")
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or(Error::Invalid)?
                .to_owned();
            let kind = parse_owner_kind(form.get("kind"))?;
            let department = optional_trimmed(form.get("department"));
            let contact = optional_trimmed(form.get("contact"));
            let expires_at =
                parse_owner_expiry(form.get("expires_in_secs"), form.get("expires_at"))?;
            Ok(Action::CreateUser {
                user_id,
                username,
                kind,
                department,
                contact,
                expires_at,
            })
        }
        InventoryRoute::UserProfile => {
            if !form.only(&[
                "csrf",
                "user_id",
                "expected_version",
                "kind",
                "department",
                "contact",
                "expires_in_secs",
                "expires_at",
            ]) {
                return Err(Error::Invalid);
            }
            let user_id = form
                .get("user_id")
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or(Error::Invalid)?
                .to_owned();
            let expected_version = form
                .get("expected_version")
                .and_then(|v| v.parse::<i64>().ok())
                .filter(|v| *v >= 0)
                .ok_or(Error::Invalid)?;
            let kind = parse_owner_kind(form.get("kind"))?;
            let department = optional_trimmed(form.get("department"));
            let contact = optional_trimmed(form.get("contact"));
            let expires_at =
                parse_owner_expiry(form.get("expires_in_secs"), form.get("expires_at"))?;
            Ok(Action::UserProfile {
                user_id,
                expected_version,
                kind,
                department,
                contact,
                expires_at,
            })
        }
        InventoryRoute::UserStatus => {
            if !form.only(&["csrf", "user_id", "status"]) {
                return Err(Error::Invalid);
            }
            let user_id = form
                .get("user_id")
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or(Error::Invalid)?
                .to_owned();
            let active = match form.get("status") {
                Some("active") => true,
                Some("disabled") => false,
                _ => return Err(Error::Invalid),
            };
            Ok(Action::UserStatus { user_id, active })
        }
        InventoryRoute::CreateDevice => {
            if !form.only(&["csrf", "device", "user_id", "vlan", "name", "kind"]) {
                return Err(Error::Invalid);
            }
            let device_id = form
                .get("device")
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or(Error::Invalid)?
                .to_owned();
            let user_id = form
                .get("user_id")
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or(Error::Invalid)?
                .to_owned();
            let vlan = form
                .get("vlan")
                .and_then(|value| value.parse::<u16>().ok())
                .filter(|vlan| (1..=4094).contains(vlan))
                .ok_or(Error::Invalid)?;
            Ok(Action::CreateDevice {
                device_id,
                user_id,
                vlan,
                name: form.get("name").unwrap_or("").to_owned(),
                kind: form.get("kind").unwrap_or("").to_owned(),
            })
        }
        InventoryRoute::ReassignDevice => {
            if !form.only(&["csrf", "device", "user_id"]) {
                return Err(Error::Invalid);
            }
            let device = form
                .get("device")
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or(Error::Invalid)?
                .to_owned();
            let new_user_id = form
                .get("user_id")
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or(Error::Invalid)?
                .to_owned();
            Ok(Action::ReassignDevice {
                device,
                new_user_id,
            })
        }
    }
}

struct BackTarget {
    page: Page,
    query: Query,
}

impl BackTarget {
    fn parse(value: &str) -> Result<Self> {
        if value.len() > 4096 || value.chars().any(|ch| ch.is_control() || ch == '#') {
            return Err(Error::Invalid);
        }
        let (path, query) = value.split_once('?').unwrap_or((value, ""));
        let page = Page::from_path(path).ok_or(Error::Invalid)?;
        let fields = Fields::decode(query.as_bytes()).ok_or(Error::Invalid)?;
        if fields.get("back").is_some() {
            return Err(Error::Invalid);
        }
        Ok(Self {
            page,
            query: Query::parse(page, &fields)?,
        })
    }

    fn field(fields: &Fields) -> Result<Option<Self>> {
        fields.get("back").map(Self::parse).transpose()
    }

    fn change_source(page: Page, fields: &Fields) -> Result<Option<Self>> {
        let back = Self::field(fields)?;
        if back.as_ref().is_some_and(|source| source.page != page) {
            return Err(Error::Invalid);
        }
        Ok(back)
    }

    fn href(&self) -> String {
        self.query.filters().href(self.page, &[])
    }
}

#[derive(Clone)]
struct AuditMinute {
    input: String,
    unix_seconds: i64,
}

impl AuditMinute {
    fn parse(value: &str) -> Result<Self> {
        if value.len() != 16 {
            return Err(Error::AuditTime);
        }
        let utc: DateTime = format!("{value}:00Z")
            .parse()
            .map_err(|_| Error::AuditTime)?;
        let unix_seconds =
            i64::try_from(utc.unix_duration().as_secs()).map_err(|_| Error::AuditTime)?;
        Ok(Self {
            input: value.to_owned(),
            unix_seconds,
        })
    }

    fn field(fields: &Fields, name: &str) -> Result<Option<Self>> {
        fields
            .get(name)
            .filter(|value| !value.is_empty())
            .map(Self::parse)
            .transpose()
    }
}

#[derive(Clone, Default)]
struct Query {
    owner: Option<String>,
    kind: Option<String>,
    device: Option<String>,
    session: Option<i64>,
    nas: Option<String>,
    q: Option<String>,
    open: Option<String>,
    transport: Option<String>,
    action: Option<String>,
    range: Option<String>,
    status: Option<String>,
    event: Option<i64>,
    audit_from: Option<AuditMinute>,
    audit_to: Option<AuditMinute>,
    limit: Option<u16>,
    page: Option<u32>,
    snapshot: Option<i64>,
    history_page: Option<u32>,
}

impl Query {
    fn parse(page: Page, fields: &Fields) -> Result<Self> {
        if !fields.only(match page {
            Page::Overview => &["limit", "back"],
            Page::Owners => &["owner", "kind", "q", "limit", "page", "back"],
            Page::Devices => &["device", "q", "status", "limit", "page", "back"],
            Page::Sessions => &[
                "device",
                "session",
                "nas",
                "q",
                "open",
                "transport",
                "limit",
                "page",
                "back",
            ],
            Page::Network => &["nas", "limit", "page", "back"],
            Page::Policies => &["device", "nas", "limit", "page", "history_page", "back"],
            Page::Credentials | Page::Enforcement => &["device", "limit", "page", "back"],
            Page::Audit => &[
                "action", "q", "from", "to", "limit", "page", "snapshot", "back",
            ],
            Page::Diagnostics => &[
                "range", "from", "to", "nas", "status", "event", "limit", "page", "back",
            ],
            Page::Operators => &["limit", "page", "back"],
            _ => &["back"],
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
        let audit_from = AuditMinute::field(fields, "from")?;
        let audit_to = AuditMinute::field(fields, "to")?;
        let range = field_id(fields.get("range"))?;
        let status = field_id(fields.get("status"))?;
        if range.is_some_and(|value| !matches!(value, "15m" | "1h" | "24h" | "custom"))
            || status.is_some_and(|value| {
                !matches!(
                    (page, value),
                    (Page::Devices, "attention") | (Page::Diagnostics, "denied")
                )
            })
        {
            return Err(Error::Invalid);
        }
        let custom = range == Some("custom")
            || (range.is_none()
                && page == Page::Diagnostics
                && (audit_from.is_some() || audit_to.is_some()));
        if (custom && (audit_from.is_none() || audit_to.is_none()))
            || ((page == Page::Audit || custom)
                && matches!((&audit_from, &audit_to), (Some(from), Some(to)) if from.unix_seconds > to.unix_seconds))
        {
            return Err(Error::AuditTime);
        }
        let event = fields
            .get("event")
            .map(|value| {
                value
                    .parse::<i64>()
                    .ok()
                    .filter(|id| *id > 0)
                    .ok_or(Error::Invalid)
            })
            .transpose()?;
        let kind = field_id(fields.get("kind"))?;
        if kind.is_some_and(|k| page != Page::Owners || radix_store::UserKind::parse(k).is_none()) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            owner: field_id(fields.get("owner"))?.map(str::to_owned),
            kind: kind.map(str::to_owned),
            device: field_id(fields.get("device"))?.map(str::to_owned),
            session,
            nas: field_id(if page == Page::Diagnostics {
                fields.get("nas").map(str::trim)
            } else {
                fields.get("nas")
            })?
            .map(str::to_owned),
            q: field_id(fields.get("q"))?.map(str::to_owned),
            open: open.map(str::to_owned),
            transport: transport.map(str::to_owned),
            action: field_id(fields.get("action"))?.map(str::to_owned),
            range: range.map(str::to_owned),
            status: status.map(str::to_owned),
            event,
            audit_from,
            audit_to,
            limit: fields
                .get("limit")
                .map(|value| limit(Some(value)))
                .transpose()?,
            page: fields.get("page").map(page_number).transpose()?,
            snapshot: fields
                .get("snapshot")
                .map(|value| {
                    value
                        .parse::<i64>()
                        .ok()
                        .filter(|id| *id > 0)
                        .ok_or(Error::Invalid)
                })
                .transpose()?,
            history_page: fields
                .get("history_page")
                .map(|value| {
                    page_number(value).and_then(|number| {
                        // Keep the skipped revision count within the store bound.
                        if u64::from(number - 1) * u64::from(NAS_HISTORY_PAGE_SIZE)
                            <= u64::from(radix_store::MAX_NAS_POLICY_HISTORY_OFFSET)
                        {
                            Ok(number)
                        } else {
                            Err(Error::Invalid)
                        }
                    })
                })
                .transpose()?,
        })
    }

    fn filters(&self) -> Filters<'_> {
        Filters {
            owner: self.owner.as_deref(),
            kind: self.kind.as_deref(),
            device: self.device.as_deref(),
            session: self.session,
            nas: self.nas.as_deref(),
            q: self.q.as_deref(),
            open: self.open.as_deref(),
            transport: self.transport.as_deref(),
            action: self.action.as_deref(),
            range: self.range.as_deref(),
            status: self.status.as_deref(),
            event: self.event,
            from: self.audit_from.as_ref().map(|minute| minute.input.as_str()),
            to: self.audit_to.as_ref().map(|minute| minute.input.as_str()),
            limit: self.limit,
            page: self.page,
            snapshot: self.snapshot,
            history_page: self.history_page,
        }
    }

    fn audit_time_range(&self) -> ConsoleAuditTimeRange {
        ConsoleAuditTimeRange {
            from: self.audit_from.as_ref().map(|minute| minute.unix_seconds),
            // An end entered with minute precision includes all of that minute.
            before: self
                .audit_to
                .as_ref()
                .map(|minute| minute.unix_seconds + 60),
        }
    }

    fn access_filter(&self) -> ConsoleAccessFilter<'_> {
        let (from, before) = match (
            self.range.as_deref(),
            self.audit_from.as_ref(),
            self.audit_to.as_ref(),
        ) {
            (Some("custom") | None, Some(from), Some(to)) => {
                (from.unix_seconds, to.unix_seconds + 60)
            }
            (range, _, _) => {
                let now = i64::try_from(UnixTime::now().as_secs()).unwrap_or(i64::MAX - 1);
                let seconds = match range {
                    Some("15m") => 900,
                    Some("24h") => 86_400,
                    _ => 3_600,
                };
                (now.saturating_sub(seconds).max(0), now + 1)
            }
        };
        ConsoleAccessFilter {
            from,
            before,
            nas: self.nas.as_deref(),
            denied: self.status.as_deref() == Some("denied"),
        }
    }

    fn window(&self) -> ConsolePage {
        let limit = self.limit.unwrap_or(DEFAULT_LIMIT);
        ConsolePage {
            limit,
            offset: u64::from(self.page.unwrap_or(1) - 1) * u64::from(limit),
        }
    }

    fn pagination(
        &self,
        page: Page,
        has_next: bool,
        back: Option<&BackTarget>,
    ) -> Option<Pagination> {
        let number = self.page.unwrap_or(1);
        let back = back.map(BackTarget::href);
        let link = |number| {
            let filters = Filters {
                page: Some(number),
                ..self.filters()
            };
            let mut href = match &back {
                Some(href) => filters.href(page, &[("back", href)]),
                None => filters.href(page, &[]),
            };
            if page == Page::Audit {
                href.push('#');
                href.push_str(AUDIT_RESULTS_ID);
            }
            href
        };
        let previous = (number > 1).then(|| link(number - 1));
        let next = number.checked_add(1).filter(|_| has_next).map(link);
        (previous.is_some() || next.is_some()).then_some(Pagination {
            number,
            previous,
            next,
        })
    }
}

fn page_number(value: &str) -> Result<u32> {
    value
        .parse::<u32>()
        .ok()
        .filter(|number| *number > 0)
        .ok_or(Error::Invalid)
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

fn request_preferences(request: &Request) -> Preferences {
    if let Some((locale, theme)) = request
        .preferences
        .as_deref()
        .and_then(|value| value.split_once('.'))
        && let (Some(locale), Some(theme)) = (Locale::parse(locale), Theme::parse(theme))
    {
        return Preferences { locale, theme };
    }
    let mut best = (0.0, Locale::En);
    for option in request
        .accept_language
        .as_deref()
        .unwrap_or_default()
        .split(',')
    {
        let (language, parameter) = option.trim().split_once(';').unwrap_or((option.trim(), ""));
        let tag = language.split('-').next().unwrap_or_default();
        let locale = if tag.eq_ignore_ascii_case("zh") {
            Locale::Zh
        } else if tag.eq_ignore_ascii_case("en") {
            Locale::En
        } else {
            continue;
        };
        let quality = if parameter.is_empty() {
            1.0
        } else {
            parameter
                .trim()
                .strip_prefix("q=")
                .and_then(|q| q.parse::<f32>().ok())
                .unwrap_or(0.0)
        };
        if quality > best.0 && quality <= 1.0 {
            best = (quality, locale);
        }
    }
    Preferences {
        locale: best.1,
        theme: Theme::System,
    }
}

fn set_preferences(fields: &Fields) -> Result<Response> {
    if !fields.only(&["locale", "theme", "next"]) {
        return Err(Error::Invalid);
    }
    let locale = fields
        .get("locale")
        .and_then(Locale::parse)
        .ok_or(Error::Invalid)?;
    let theme = fields
        .get("theme")
        .and_then(Theme::parse)
        .ok_or(Error::Invalid)?;
    let next = fields.get("next").unwrap_or(HOME);
    if next != LOGIN && Page::from_path(next).is_none() {
        return Err(Error::Invalid);
    }
    Ok(Response::redirect(next).preferences_cookie(Preferences { locale, theme }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_minute_accepts_native_utc_input_and_rejects_invalid_dates() {
        for (value, seconds) in [
            ("1970-01-01T00:00", 0),
            ("2000-02-29T12:34", 951_827_640),
            ("9999-12-31T23:59", 253_402_300_740),
        ] {
            assert_eq!(
                AuditMinute::parse(value).ok().map(|m| m.unix_seconds),
                Some(seconds)
            );
        }
        for value in [
            "1969-12-31T23:59",
            "2100-02-29T00:00",
            "2026-04-31T12:00",
            "2026-01-01T24:00",
            "2026-01-01T12:00Z",
            "2026-01-01 12:00",
        ] {
            assert!(
                matches!(AuditMinute::parse(value), Err(Error::AuditTime)),
                "{value}"
            );
        }
    }

    #[test]
    fn expired_recovery_and_inventory_forms_enforce_boundaries() {
        let mut device = radix_store::ConsoleDevice {
            id: "dev-1".to_owned(),
            display_name: None,
            device_type: None,
            profile_version: 0,
            active: true,
            owner_id: "u1".to_owned(),
            owner_username: "Alice".to_owned(),
            owner_kind: radix_store::UserKind::Employee,
            owner_department: None,
            owner_expires_at: None,
            owner_active: true,
            vlan: Some(10),
            policy_version: Some(1),
            credential_count: 1,
            revoked_credentials: 0,
            expired_credentials: 1,
            pending_credentials: 0,
            unpinned_credentials: 0,
            usable_credentials: 0,
            last_expired_at: Some(100),
            next_valid_at: None,
            usable_until: None,
            readiness: radix_store::ConsoleReadiness::Expired,
            checked_at: 200,
            disabled_reason: None,
            disabled_at: None,
            open_bindings: 0,
        };
        assert!(!can_invite(&device));
        assert!(can_invite_recovery(&device));
        assert!(can_prepare_invitation(&device));

        // A revoked certificate prevents recovery re-enrollment even if another expired.
        device.revoked_credentials = 1;
        assert!(!can_invite_recovery(&device));
        assert!(!can_prepare_invitation(&device));

        let create_user = Fields::decode(b"user_id=u1&username=Alice").unwrap();
        assert!(matches!(
            inventory_action(InventoryRoute::CreateUser, &create_user),
            Ok(Action::CreateUser { user_id, username, kind: radix_store::UserKind::Employee, .. })
                if user_id == "u1" && username == "Alice"
        ));
        let bad_vlan = Fields::decode(b"device=d1&user_id=u1&vlan=0").unwrap();
        assert!(matches!(
            inventory_action(InventoryRoute::CreateDevice, &bad_vlan),
            Err(Error::Invalid)
        ));
    }
}
