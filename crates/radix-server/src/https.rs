//! Bounded HTTP/1.1 transport with disjoint enrollment and management routes.
use crate::{
    config::{Config, hex32},
    console,
    issuer::Issuer,
    management, tls,
};
use radix_store::{EnrollmentError, Identity, Store};
use rustls::{ProtocolVersion, pki_types::UnixTime};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{Semaphore, mpsc, oneshot},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

pub(crate) const LIMIT: Duration = Duration::from_secs(10);
const HEADER_LIMIT: usize = 8192;
const BODY_LIMIT: usize = 8192;
type Result<T> = std::result::Result<T, &'static str>;

pub(crate) struct Transport {
    pub(crate) server: tls::Server,
    endpoint: Endpoint,
    mode: String,
}

enum Endpoint {
    Enrollment(Box<Issuer>),
    Management {
        database: PathBuf,
        readers: Arc<Semaphore>,
        console: Option<Arc<console::Console>>,
    },
    OperatorConsole {
        readers: Arc<Semaphore>,
        console: Arc<console::Console>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route {
    Enroll,
    Renew,
    Audit,
    GetPolicy,
    Set,
    Rollback,
    GetNasPolicy,
    ListNasPolicies,
    SetNasPolicy,
    ClearNasPolicy,
    RollbackNasPolicy,
}

impl Route {
    fn management(self) -> bool {
        matches!(
            self,
            Self::Audit
                | Self::GetPolicy
                | Self::Set
                | Self::Rollback
                | Self::GetNasPolicy
                | Self::ListNasPolicies
                | Self::SetNasPolicy
                | Self::ClearNasPolicy
                | Self::RollbackNasPolicy
        )
    }
}

struct Request {
    route: Route,
    token: Zeroizing<[u8; 32]>,
    body: Zeroizing<Vec<u8>>,
}

enum Incoming {
    Api(Request),
    Console(console::Request),
}

pub(crate) enum Response {
    Json(serde_json::Value),
    Conflict,
    Certificate(Vec<u8>),
    Malformed,
    Denied,
    Unavailable,
    Console(console::Response),
}

impl Response {
    fn status(&self) -> (u16, &'static str) {
        match self {
            Self::Certificate(_) | Self::Json(_) => (200, "OK"),
            Self::Conflict => (409, "Conflict"),
            Self::Malformed => (400, "Bad Request"),
            Self::Denied => (403, "Forbidden"),
            Self::Unavailable => (503, "Service Unavailable"),
            Self::Console(response) => (response.status, response.reason()),
        }
    }

    async fn write(&self, stream: &mut (impl AsyncWrite + Unpin)) -> std::io::Result<()> {
        if let Self::Console(response) = self {
            return response.write(stream).await;
        }
        let (code, reason) = self.status();
        let encoded;
        let (content_type, body) = match self {
            Self::Json(value) => {
                encoded = value.to_string();
                ("Content-Type: application/json\r\n", encoded.as_bytes())
            }
            Self::Certificate(der) => ("Content-Type: application/pkix-cert\r\n", der.as_slice()),
            _ => ("", &[][..]),
        };
        let headers = format!(
            "HTTP/1.1 {code} {reason}\r\nConnection: close\r\nCache-Control: no-store\r\n{content_type}Content-Length: {}\r\n\r\n",
            body.len()
        );
        stream.write_all(headers.as_bytes()).await?;
        stream.write_all(body).await?;
        stream.flush().await?;
        stream.shutdown().await
    }
}

// Reject competing framing, duplicate credentials and unsolicited upgrades.
fn headers(raw: &[u8], management: bool) -> Option<(Route, Zeroizing<[u8; 32]>, usize)> {
    let mut fields = [httparse::EMPTY_HEADER; 32];
    let mut request = httparse::Request::new(&mut fields);
    if request.parse(raw).ok()? != httparse::Status::Complete(raw.len())
        || request.method != Some("POST")
        || request.version != Some(1)
        || !raw.starts_with(b"POST ")
        || raw
            .split(|b| *b == b'\n')
            .any(|line| !line.is_empty() && !line.ends_with(b"\r"))
    {
        return None;
    }
    let route = match request.path? {
        "/v1/enroll" => Route::Enroll,
        "/v1/renew" => Route::Renew,
        "/v1/audit/search" => Route::Audit,
        "/v1/policy/get" => Route::GetPolicy,
        "/v1/policy/set" => Route::Set,
        "/v1/policy/rollback" => Route::Rollback,
        "/v1/policy/nas/get" => Route::GetNasPolicy,
        "/v1/policy/nas/list" => Route::ListNasPolicies,
        "/v1/policy/nas/set" => Route::SetNasPolicy,
        "/v1/policy/nas/clear" => Route::ClearNasPolicy,
        "/v1/policy/nas/rollback" => Route::RollbackNasPolicy,
        _ => return None,
    };
    if route.management() != management {
        return None;
    }
    let media: &[u8] = if management {
        b"application/json"
    } else {
        b"application/pkcs10"
    };
    let mut host = false;
    let mut has_type = false;
    let mut length = None;
    let mut token = None;
    for field in request.headers {
        match field.name.to_ascii_lowercase().as_str() {
            "host"
                if !host
                    && !field.value.is_empty()
                    && field.value.iter().all(u8::is_ascii_graphic) =>
            {
                host = true
            }
            "content-type" if !has_type && field.value.eq_ignore_ascii_case(media) => {
                has_type = true
            }
            "content-length" if length.is_none() && field.value.iter().all(u8::is_ascii_digit) => {
                length = Some(
                    std::str::from_utf8(field.value)
                        .ok()?
                        .parse::<usize>()
                        .ok()?,
                );
            }
            "authorization" if token.is_none() => {
                token = Some(Zeroizing::new(hex32(
                    field.value.strip_prefix(b"Bearer ")?,
                )?));
            }
            "host" | "content-type" | "content-length" | "authorization" | "transfer-encoding"
            | "content-encoding" | "expect" | "upgrade" | "trailer" => return None,
            _ => {}
        }
    }
    let size = length?;
    if !host || !has_type || !(1..=BODY_LIMIT).contains(&size) {
        return None;
    }
    Some((route, token?, size))
}

// Bound headers and body separately, including partial reads.
async fn read_incoming(
    stream: &mut (impl AsyncRead + Unpin),
    management: bool,
    browser: bool,
) -> Option<Incoming> {
    let mut raw = Zeroizing::new(vec![0; HEADER_LIMIT]);
    let mut n: usize = 0;
    let end = loop {
        if n == HEADER_LIMIT {
            return None;
        }
        let start = n.saturating_sub(3);
        let count = stream.read(&mut raw[n..]).await.ok()?;
        if count == 0 {
            return None;
        }
        n += count;
        if let Some(i) = raw[start..n].windows(4).position(|b| b == b"\r\n\r\n") {
            break start + i + 4;
        }
    };
    let head = &raw[..end];
    let (mut incoming, size) = if browser && console::is_console(head) {
        let (request, size) = console::Request::parse_head(head, BODY_LIMIT)?;
        (Incoming::Console(request), size)
    } else {
        let (route, token, size) = headers(head, management)?;
        (
            Incoming::Api(Request {
                route,
                token,
                body: Zeroizing::new(Vec::new()),
            }),
            size,
        )
    };
    if n - end > size {
        return None;
    }
    let mut body = Zeroizing::new(vec![0; size]);
    body[..n - end].copy_from_slice(&raw[end..n]);
    stream.read_exact(&mut body[n - end..]).await.ok()?;
    match &mut incoming {
        Incoming::Api(request) => request.body = body,
        Incoming::Console(request) => request.body = body,
    }
    Some(incoming)
}

/// Recheck live state in the same serialized writer that owns EAP and accounting.
pub(crate) enum Job {
    Api(ApiJob),
    Console(console::Job),
    Operator(console::OperatorJob),
    SelfEnroll(console::SelfEnrollJob),
}

impl Job {
    pub(crate) fn process(self, db: &mut Store) {
        match self {
            Self::Api(job) => job.process(db),
            Self::Console(job) => job.process(db),
            Self::Operator(job) => job.process(db),
            Self::SelfEnroll(job) => job.process(db),
        }
    }
}

pub(crate) struct ApiJob {
    service: Arc<Transport>,
    current: Option<tls::Peer>,
    request: Request,
    reply: oneshot::Sender<Response>,
}

impl ApiJob {
    fn process(self, db: &mut Store) {
        if self.reply.is_closed() {
            return;
        }
        let result = self.execute(db);
        let _ = self.reply.send(result);
    }

    fn execute(&self, db: &mut Store) -> Response {
        if self.service.server.check().is_err() {
            return Response::Unavailable;
        }
        if self
            .current
            .as_ref()
            .is_some_and(|peer| peer.not_after <= UnixTime::now().as_secs())
        {
            return Response::Denied;
        }
        let issuer = match &self.service.endpoint {
            Endpoint::Management { .. } if self.current.is_some() => {
                return management::change(
                    db,
                    &self.request.token,
                    self.request.route,
                    &self.request.body,
                );
            }
            Endpoint::Enrollment(issuer) if self.service.server.trusts(issuer.id()) => issuer,
            _ => return Response::Denied,
        };
        let identity = self.current.as_ref().map(|peer| Identity {
            issuer_id: &peer.issuer_id,
            serial: &peer.serial,
            fingerprint: &peer.fingerprint,
        });
        let csr = &self.request.body;
        match db.issue_with_owner_cap(
            &self.request.token,
            &Sha256::digest(csr).into(),
            issuer.id(),
            identity.as_ref(),
            |cap| issuer.issue_with_cap(csr, cap),
        ) {
            Ok(der) => Response::Certificate(der),
            Err(EnrollmentError::Forbidden) => Response::Denied,
            Err(EnrollmentError::Storage) => Response::Unavailable,
        }
    }
}

impl Transport {
    pub(crate) fn enrollment(config: &Config) -> Result<Arc<Self>> {
        let opts = config
            .enrollment
            .as_ref()
            .ok_or("missing enrollment configuration")?;
        let ca = &config.eap_tls.as_ref().ok_or("missing EAP-TLS")?.ca_file;
        let server =
            tls::Server::enrollment(ca, &opts.cert_file, &opts.key_file, &opts.post_quantum)?;
        let issuer = Issuer::load(&opts.issuer_file, &opts.issuer_key_file)?;
        if !server.trusts(issuer.id()) {
            return Err("issuing CA is not trusted by EAP-TLS");
        }
        Ok(Arc::new(Self {
            server,
            endpoint: Endpoint::Enrollment(Box::new(issuer)),
            mode: opts.post_quantum.clone(),
        }))
    }

    pub(crate) fn management(config: &Config, active_issuer: Option<&str>) -> Result<Arc<Self>> {
        let opts = config
            .management
            .as_ref()
            .ok_or("missing management configuration")?;
        let server = tls::Server::management(
            &opts.ca_file,
            &opts.cert_file,
            &opts.key_file,
            &opts.post_quantum,
        )?;
        Ok(Arc::new(Self {
            server,
            endpoint: Endpoint::Management {
                database: config.database.clone(),
                readers: Arc::new(Semaphore::new(4)),
                console: config
                    .console
                    .as_ref()
                    .filter(|settings| !settings.managed())
                    .map(|_| console::Console::from_config(config, active_issuer))
                    .transpose()?,
            },
            mode: opts.post_quantum.clone(),
        }))
    }

    pub(crate) fn operator_console(
        config: &Config,
        active_issuer: Option<&str>,
    ) -> Result<Arc<Self>> {
        let opts = config
            .console
            .as_ref()
            .ok_or("missing console configuration")?;
        let cert = opts
            .cert_file
            .as_ref()
            .ok_or("missing console certificate")?;
        let key = opts
            .key_file
            .as_ref()
            .ok_or("missing console private key")?;
        Ok(Arc::new(Self {
            server: tls::Server::console(cert, key, &opts.post_quantum)?,
            endpoint: Endpoint::OperatorConsole {
                readers: Arc::new(Semaphore::new(4)),
                console: console::Console::from_config(config, active_issuer)?,
            },
            mode: opts.post_quantum.clone(),
        }))
    }

    pub(crate) fn issuer_id(&self) -> Option<&str> {
        match &self.endpoint {
            Endpoint::Enrollment(issuer) => Some(issuer.id()),
            Endpoint::Management { .. } | Endpoint::OperatorConsole { .. } => None,
        }
    }

    pub(crate) fn closed_event(&self) -> &'static str {
        match self.endpoint {
            Endpoint::Management { .. } => "management_closed",
            Endpoint::OperatorConsole { .. } => "operator_console_closed",
            Endpoint::Enrollment(_) => "enrollment_closed",
        }
    }

    // A missing address may require scanning the entire accounting history.
    // Keep that work off the RADIUS loop and hold the permit even after timeout.
    async fn dispatch(
        self: &Arc<Self>,
        current: Option<tls::Peer>,
        request: Request,
        sender: mpsc::Sender<Job>,
    ) -> Response {
        if matches!(
            request.route,
            Route::Audit | Route::GetPolicy | Route::GetNasPolicy | Route::ListNasPolicies
        ) {
            let Endpoint::Management {
                database, readers, ..
            } = &self.endpoint
            else {
                return Response::Denied;
            };
            let Ok(_permit) = readers.clone().try_acquire_owned() else {
                return Response::Unavailable;
            };
            let path = database.clone();
            let service = self.clone();
            let task = tokio::task::spawn_blocking(move || {
                let _slot = _permit;
                if current.is_none_or(|peer| peer.not_after <= UnixTime::now().as_secs())
                    || service.server.check().is_err()
                {
                    return Response::Denied;
                }
                match request.route {
                    Route::GetPolicy => {
                        management::get_policy(&path, &request.token, &request.body)
                    }
                    Route::GetNasPolicy => {
                        management::get_nas_policy(&path, &request.token, &request.body)
                    }
                    Route::ListNasPolicies => {
                        management::list_nas_policies(&path, &request.token, &request.body)
                    }
                    _ => management::audit(&path, &request.token, &request.body),
                }
            });
            return timeout(LIMIT, task)
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or(Response::Unavailable);
        }
        let (reply, receiver) = oneshot::channel();
        let job = Job::Api(ApiJob {
            service: self.clone(),
            current,
            request,
            reply,
        });
        if sender.try_send(job).is_err() {
            return Response::Unavailable;
        }
        timeout(LIMIT, receiver)
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or(Response::Unavailable)
    }

    pub(crate) async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
        self: Arc<Self>,
        stream: S,
        peer: SocketAddr,
        sender: mpsc::Sender<Job>,
    ) -> Result<()> {
        self.server.check()?;
        let acceptor = TlsAcceptor::from(self.server.config());
        let mut stream = timeout(LIMIT, acceptor.accept(stream))
            .await
            .map_err(|_| "https_handshake_timeout")?
            .map_err(|_| "https_handshake_failed")?;
        let management = matches!(self.endpoint, Endpoint::Management { .. });
        let operators = matches!(self.endpoint, Endpoint::OperatorConsole { .. });
        let browser = match &self.endpoint {
            Endpoint::Management {
                readers,
                console: Some(console),
                ..
            }
            | Endpoint::OperatorConsole { readers, console } => Some((readers, console)),
            _ => None,
        };
        let request = timeout(
            LIMIT,
            read_incoming(&mut stream, management, browser.is_some()),
        )
        .await
        .map_err(|_| "https_request_timeout")?;
        let (_, session) = stream.get_ref();
        let version = match session.protocol_version() {
            Some(ProtocolVersion::TLSv1_2) => "TLS1.2",
            Some(ProtocolVersion::TLSv1_3) => "TLS1.3",
            _ => return Err("https_tls_version"),
        };
        let group = session
            .negotiated_key_exchange_group()
            .and_then(|g| g.name().as_str())
            .ok_or("https_tls_group")?;
        let response = match request {
            Some(Incoming::Console(request)) => {
                let current = session
                    .peer_certificates()
                    .and_then(|chain| self.server.client(chain).ok());
                if let Some((readers, console)) = browser
                    && (operators || current.is_some())
                {
                    let resources = console::Resources {
                        readers: readers.clone(),
                        transport: self.clone(),
                        writer: sender,
                    };
                    Response::Console(
                        console
                            .clone()
                            .serve(request, current, peer.ip(), resources)
                            .await,
                    )
                } else {
                    Response::Denied
                }
            }
            Some(Incoming::Api(request)) if !operators => {
                let current = match (request.route, session.peer_certificates()) {
                    (Route::Enroll, None | Some([])) => Ok(None),
                    (
                        Route::Renew
                        | Route::Audit
                        | Route::GetPolicy
                        | Route::Set
                        | Route::Rollback
                        | Route::GetNasPolicy
                        | Route::ListNasPolicies
                        | Route::SetNasPolicy
                        | Route::ClearNasPolicy
                        | Route::RollbackNasPolicy,
                        Some(chain),
                    ) => self.server.client(chain).map(Some),
                    _ => Err("https_invalid_client"),
                };
                if let Ok(current) = current {
                    self.dispatch(current, request, sender).await
                } else {
                    Response::Denied
                }
            }
            _ => Response::Malformed,
        };
        eprintln!(
            "{}",
            json!({
                "event":if operators {"operator_console"} else if management {"management"} else {"enrollment"},"family":if peer.is_ipv4() {4} else {6},
                "mode":self.mode,"tls_version":version,"tls_group":group,
                "status":response.status().0
            })
        );
        timeout(LIMIT, response.write(&mut stream))
            .await
            .map_err(|_| "https_write_timeout")?
            .map_err(|_| "https_write_failed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn read_request(
        stream: &mut (impl AsyncRead + Unpin),
        management: bool,
    ) -> Option<Request> {
        match read_incoming(stream, management, false).await? {
            Incoming::Api(request) => Some(request),
            Incoming::Console(_) => None,
        }
    }

    #[tokio::test]
    async fn request_limits_and_ambiguous_framing() {
        let request = format!(
            "POST /v1/enroll HTTP/1.1\r\nHost: [::1]:18443\r\nAuthorization: Bearer {}\r\nContent-Type: application/pkcs10\r\nContent-Length: 3\r\n\r\nabc",
            "ab".repeat(32)
        );
        let parsed = read_request(&mut request.as_bytes(), false).await.unwrap();
        assert_eq!(parsed.body.as_slice(), b"abc");
        assert_eq!(*parsed.token, [0xab; 32]);
        assert!(parsed.route == Route::Enroll);
        assert!(read_request(&mut request.as_bytes(), true).await.is_none());
        let query = request
            .replace("enroll", "audit/search")
            .replace("pkcs10", "json");
        assert!(read_request(&mut query.as_bytes(), false).await.is_none());
        assert!(read_request(&mut query.as_bytes(), true).await.is_some());
        for bad in [
            request.replace("POST ", "GET "),
            request.replace("HTTP/1.1", "HTTP/1.0"),
            request.replace("/v1/enroll", "/v1/enroll?token=bad"),
            request.replace("Host: ", "Host: other\r\nHOST: "),
            request.replace(
                "Authorization: ",
                "Authorization: Bearer 00\r\nAuthorization: ",
            ),
            request.replace(
                "Content-Length: ",
                "Transfer-Encoding: chunked\r\nContent-Length: ",
            ),
            request.replace("Content-Length: ", "content-length: 3\r\nContent-Length: "),
            request.replace("Length: 3", "Length: 0"),
            request.replace("Length: 3", "Length: 8193"),
            request.replace("Length: 3", "Length: 2"),
            request.replace("Length: 3", "Length: 4"),
            request.replace("\r\n", "\n"),
            request.replace("[::1]", &"x".repeat(HEADER_LIMIT)),
        ] {
            assert!(read_request(&mut bad.as_bytes(), false).await.is_none());
        }
    }
}
