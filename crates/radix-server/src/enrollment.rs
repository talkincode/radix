//! One length-delimited PKCS#10 request per HTTPS connection.
use crate::{
    config::{Config, hex32},
    issuer::Issuer,
    tls,
};
use radix_store::{EnrollmentError, Identity, Store};
use rustls::{ProtocolVersion, pki_types::UnixTime};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, oneshot},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

const LIMIT: Duration = Duration::from_secs(10);
const HEADER_LIMIT: usize = 8192;
const BODY_LIMIT: usize = 8192;
type Result<T> = std::result::Result<T, &'static str>;

pub(crate) struct Transport {
    server: tls::Server,
    issuer: Issuer,
    mode: String,
}

struct Request {
    renew: bool,
    token: Zeroizing<[u8; 32]>,
    csr: Vec<u8>,
}

enum Response {
    Certificate(Vec<u8>),
    Malformed,
    Denied,
    Unavailable,
}

impl Response {
    fn status(&self) -> (u16, &'static str) {
        match self {
            Self::Certificate(_) => (200, "OK"),
            Self::Malformed => (400, "Bad Request"),
            Self::Denied => (403, "Forbidden"),
            Self::Unavailable => (503, "Service Unavailable"),
        }
    }

    async fn write(&self, stream: &mut (impl AsyncWrite + Unpin)) -> std::io::Result<()> {
        let (code, reason) = self.status();
        let (content_type, body) = match self {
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
fn headers(raw: &[u8]) -> Option<(bool, Zeroizing<[u8; 32]>, usize)> {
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
    let renew = match request.path? {
        "/v1/enroll" => false,
        "/v1/renew" => true,
        _ => return None,
    };
    let mut host = false;
    let mut pkcs10 = false;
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
            "content-type"
                if !pkcs10 && field.value.eq_ignore_ascii_case(b"application/pkcs10") =>
            {
                pkcs10 = true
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
    if !host || !pkcs10 || !(1..=BODY_LIMIT).contains(&size) {
        return None;
    }
    Some((renew, token?, size))
}

// Bound headers and body separately, including partial reads.
async fn read_request(stream: &mut (impl AsyncRead + Unpin)) -> Option<Request> {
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
    let (renew, token, size) = headers(&raw[..end])?;
    if n - end > size {
        return None;
    }
    let mut csr = vec![0; size];
    csr[..n - end].copy_from_slice(&raw[end..n]);
    stream.read_exact(&mut csr[n - end..]).await.ok()?;
    Some(Request { renew, token, csr })
}

/// Recheck live state in the same serialized writer that owns EAP and accounting.
pub(crate) struct Job {
    service: Arc<Transport>,
    current: Option<tls::Peer>,
    request: Request,
    reply: oneshot::Sender<Response>,
}

impl Job {
    pub(crate) fn process(self, db: &mut Store) {
        if self.reply.is_closed() {
            return;
        }
        let result = self.issue(db);
        let _ = self.reply.send(result);
    }

    fn issue(&self, db: &mut Store) -> Response {
        let issuer = &self.service.issuer;
        if self.service.server.check().is_err() || !self.service.server.trusts(issuer.id()) {
            return Response::Unavailable;
        }
        if self
            .current
            .as_ref()
            .is_some_and(|peer| peer.not_after <= UnixTime::now().as_secs())
        {
            return Response::Denied;
        }
        let identity = self.current.as_ref().map(|peer| Identity {
            issuer_id: &peer.issuer_id,
            serial: &peer.serial,
            fingerprint: &peer.fingerprint,
        });
        let csr = &self.request.csr;
        match db.issue(
            &self.request.token,
            &Sha256::digest(csr).into(),
            issuer.id(),
            identity.as_ref(),
            || issuer.issue(csr),
        ) {
            Ok(der) => Response::Certificate(der),
            Err(EnrollmentError::Forbidden) => Response::Denied,
            Err(EnrollmentError::Storage) => Response::Unavailable,
        }
    }
}

impl Transport {
    pub(crate) fn new(config: &Config) -> Result<Arc<Self>> {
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
            issuer,
            mode: opts.post_quantum.clone(),
        }))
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
            .map_err(|_| "enrollment_handshake_timeout")?
            .map_err(|_| "enrollment_handshake_failed")?;
        let request = timeout(LIMIT, read_request(&mut stream))
            .await
            .map_err(|_| "enrollment_request_timeout")?;
        let (_, session) = stream.get_ref();
        let version = match session.protocol_version() {
            Some(ProtocolVersion::TLSv1_2) => "TLS1.2",
            Some(ProtocolVersion::TLSv1_3) => "TLS1.3",
            _ => return Err("enrollment_tls_version"),
        };
        let group = session
            .negotiated_key_exchange_group()
            .and_then(|g| g.name().as_str())
            .ok_or("enrollment_tls_group")?;
        let response = if let Some(request) = request {
            let current = match (request.renew, session.peer_certificates()) {
                (false, None | Some([])) => Ok(None),
                (true, Some(chain)) => self.server.client(chain).map(Some),
                _ => Err("enrollment_invalid_client"),
            };
            if let Ok(current) = current {
                let (reply, receiver) = oneshot::channel();
                let job = Job {
                    service: self.clone(),
                    current,
                    request,
                    reply,
                };
                if sender.try_send(job).is_err() {
                    Response::Unavailable
                } else {
                    timeout(LIMIT, receiver)
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                        .unwrap_or(Response::Unavailable)
                }
            } else {
                Response::Denied
            }
        } else {
            Response::Malformed
        };
        eprintln!(
            "{}",
            json!({
                "event":"enrollment","family":if peer.is_ipv4() {4} else {6},
                "mode":self.mode,"tls_version":version,"tls_group":group,
                "status":response.status().0
            })
        );
        timeout(LIMIT, response.write(&mut stream))
            .await
            .map_err(|_| "enrollment_write_timeout")?
            .map_err(|_| "enrollment_write_failed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn request_limits_and_ambiguous_framing() {
        let request = format!(
            "POST /v1/enroll HTTP/1.1\r\nHost: [::1]:18443\r\nAuthorization: Bearer {}\r\nContent-Type: application/pkcs10\r\nContent-Length: 3\r\n\r\nabc",
            "ab".repeat(32)
        );
        let parsed = read_request(&mut request.as_bytes()).await.unwrap();
        assert_eq!(parsed.csr, b"abc");
        assert_eq!(*parsed.token, [0xab; 32]);
        assert!(!parsed.renew);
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
            assert!(read_request(&mut bad.as_bytes()).await.is_none());
        }
    }
}
