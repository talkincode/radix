use crate::{
    config::Config,
    disconnect,
    eap::{Engine, Replay},
    https, radsec,
};
#[path = "session.rs"]
pub(crate) mod session;
#[path = "tls_policy.rs"]
pub(crate) mod tls_policy;
use radix_radius::{Code, verify_request};
use radix_store::{Accounting, Store, Trace, Transport};
use serde_json::json;
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::{HashMap, VecDeque},
    future::poll_fn,
    net::SocketAddr,
    path::Path,
    sync::Arc,
    task::Poll,
    time::{Duration, Instant},
};
use tls_policy::Services;
use tokio::{
    io::ReadBuf,
    net::{TcpListener, UdpSocket},
    sync::{Semaphore, mpsc},
    task::JoinSet,
};

const TTL: Duration = Duration::from_secs(30);
const CAPACITY: usize = 4096;

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
struct Key {
    listener: usize,
    peer: SocketAddr,
    fingerprint: [u8; 32],
}

#[derive(Default)]
struct Cache {
    order: VecDeque<(Instant, Key)>,
    replies: HashMap<Key, (i64, Vec<u8>, Replay)>,
}

impl Cache {
    fn expire(&mut self, now: Instant) {
        while self
            .order
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at) >= TTL)
        {
            self.evict();
        }
    }
    fn evict(&mut self) {
        if let Some((_, key)) = self.order.pop_front() {
            self.replies.remove(&key);
        }
    }
    fn insert(&mut self, key: Key, id: i64, reply: Vec<u8>, replay: Replay) {
        if self.order.len() >= CAPACITY {
            self.evict();
        }
        self.order.push_back((Instant::now(), key));
        self.replies.insert(key, (id, reply, replay));
    }
}

pub(crate) struct Handler {
    eap: Option<Engine>,
    config: Config,
    db: Store,
    cache: Cache,
    tls_approval_version: Option<i64>,
}

struct RadSecPeer<'a> {
    nas: &'a str,
    version: &'static str,
    group: &'static str,
    track_sessions: bool,
}

impl Handler {
    pub(crate) fn new(config: Config, services: Services) -> Result<Self, &'static str> {
        let mut db = if config.require_tls_approval {
            Store::open_for_tls_service(&config.database, &services.policy(&config).digest()?)
        } else {
            Store::open(&config.database)
        }
        .map_err(|_| "database unavailable or migration failed")?;
        let approval = db
            .approved_tls()
            .map_err(|_| "invalid TLS approval history")?;
        match approval {
            Some(record)
                if config.require_tls_approval
                    && record.digest == services.policy(&config).digest()? => {}
            None if !config.require_tls_approval => {}
            _ => return Err("TLS approval required or does not match"),
        }
        db.configure_with_tls(&config.devices, approval)
            .map_err(|_| "cannot commit NAS snapshot")?;
        Ok(Self {
            config,
            db,
            tls_approval_version: approval.map(|a| a.version),
            eap: services.eap,
            cache: Cache::default(),
        })
    }

    // Single writer: no second request can advance state before commit.
    pub(crate) fn handle(
        &mut self,
        listener: usize,
        expected: Code,
        peer: SocketAddr,
        wire: &[u8],
    ) -> Option<(i64, Vec<u8>)> {
        self.process(listener, expected, peer, wire, None)
            .map(|(id, response)| (id, response.packet))
    }

    pub(crate) fn https(&mut self, job: https::Job) {
        job.process(&mut self.db);
    }

    pub(crate) fn frame(&mut self, frame: radsec::Frame) {
        if frame.reply.is_closed() || frame.validity.check().is_err() {
            return;
        }
        let code = match frame.packet.first() {
            Some(1) => Code::AccessRequest,
            Some(4) => Code::AccountingRequest,
            _ => return,
        };
        let result = self.process(
            usize::MAX,
            code,
            frame.peer,
            &frame.packet,
            Some(RadSecPeer {
                nas: &frame.nas,
                version: frame.version,
                group: frame.group,
                track_sessions: frame.track_sessions,
            }),
        );
        let _ = frame.reply.send(result.map(|(_, response)| response));
    }

    fn process(
        &mut self,
        listener: usize,
        expected: Code,
        peer: SocketAddr,
        wire: &[u8],
        tls: Option<RadSecPeer<'_>>,
    ) -> Option<(i64, radsec::Response)> {
        let family = if peer.is_ipv4() { 4 } else { 6 };
        let mut hash = Sha256::new();
        let (nas, secret, digest_key, transport) = if let Some(&RadSecPeer {
            nas,
            version,
            group,
            ..
        }) = tls.as_ref()
        {
            let mode = &self.config.radsec.as_ref()?.post_quantum;
            hash.update(version);
            hash.update([0]);
            hash.update(group);
            hash.update([0]);
            // RFC 6614's wire value is public. Keep using the private NAS
            // key for persistent session tokens, including across transports.
            (
                nas,
                b"radsec".as_slice(),
                self.config.nas_secret(nas)?,
                Transport::RadSec {
                    version,
                    group,
                    mode,
                },
            )
        } else {
            let Some((nas, secret)) = self.config.lookup(peer.ip()) else {
                eprintln!(
                    "{}",
                    json!({"event":"drop","reason":"unknown_source","family":family})
                );
                return None;
            };
            let Some(secret) = secret else {
                eprintln!(
                    "{}",
                    json!({"event":"drop","reason":"disabled","family":family,"nas":nas})
                );
                return None;
            };
            (nas, secret, secret, Transport::Udp)
        };
        hash.update(nas);
        hash.update([0]);
        // Ignore padding exactly as the codec does. Only verified, committed
        // responses from this immutable startup snapshot ever enter the cache.
        let size = wire
            .get(2..4)
            .map(|v| usize::from(u16::from_be_bytes([v[0], v[1]])))
            .unwrap_or(0);
        let key = Key {
            listener,
            peer,
            fingerprint: hash
                .chain_update(wire.get(..size).unwrap_or(wire))
                .finalize()
                .into(),
        };
        let now = Instant::now();
        self.cache.expire(now);
        if let Some(engine) = &mut self.eap {
            engine.expire(now);
        }
        if let Some((id, reply, guard)) = self.cache.replies.get(&key) {
            let valid = match guard {
                Replay::Plain => true,
                Replay::Challenge(state) => {
                    self.eap.as_ref().is_some_and(|engine| engine.active(state))
                }
                Replay::Grant { id, not_after } => {
                    rustls::pki_types::UnixTime::now().as_secs() < *not_after
                        && self.db.grant_valid(nas, id).unwrap_or(false)
                }
            };
            if !valid {
                eprintln!(
                    "{}",
                    json!({"event":"drop","reason":"stale_replay","trace_id":id,"family":family})
                );
                return None;
            }
            eprintln!(
                "{}",
                json!({"event":"retransmit","trace_id":id,"family":family})
            );
            return Some((
                *id,
                radsec::Response {
                    packet: reply.clone(),
                    binding: None,
                },
            ));
        }
        let req = match verify_request(wire, expected, secret) {
            Ok(req) => req,
            Err(reason) => {
                eprintln!(
                    "{}",
                    json!({"event":"drop","reason":format!("{reason:?}"),"family":family,"source_candidate":nas})
                );
                return None;
            }
        };
        if req.has_eap()
            && let Some(engine) = &mut self.eap
        {
            let response = match engine.handle(
                (nas, family),
                transport,
                wire[1],
                &req,
                secret,
                &mut self.db,
            ) {
                Ok(reply) => reply,
                Err(reason) => {
                    eprintln!(
                        "{}",
                        json!({"event":"drop","reason":reason,"family":family,"nas":nas})
                    );
                    return None;
                }
            };
            let id = response.trace_id;
            eprintln!(
                "{}",
                json!({"event":"decision","trace_id":id,"nas":nas,"family":family,
                    "identifier":wire[1],"decision":response.decision,"eap":true})
            );
            self.cache
                .insert(key, id, response.wire.clone(), response.replay);
            return Some((
                id,
                radsec::Response {
                    packet: response.wire,
                    binding: None,
                },
            ));
        }
        let response = match req.baseline_response(secret) {
            Ok(response) => response,
            Err(reason) => {
                eprintln!(
                    "{}",
                    json!({"event":"drop","reason":format!("{reason:?}"),"family":family,"source_candidate":nas})
                );
                return None;
            }
        };
        let session_token = response
            .session_id
            .map(|id| session::token(digest_key, nas, id));
        let trace = Trace {
            nas_id: nas,
            family,
            identifier: wire[1],
            eap: response.eap,
            status: response.status,
            session_token,
            framed_count: response.framed_count,
        };
        let result = if expected == Code::AccountingRequest {
            let accounting = Accounting {
                grant_id: req.grant_id,
                addresses: &req.addresses,
            };
            if tls.is_some_and(|peer| peer.track_sessions) {
                self.db
                    .record_accounting_with_binding(&trace, &accounting, transport)
            } else {
                self.db
                    .record_accounting_over(&trace, &accounting, transport)
                    .map(|id| (id, false))
            }
        } else {
            self.db.record_over(&trace, transport).map(|id| (id, false))
        };
        let Ok((id, opened)) = result else {
            eprintln!(
                "{}",
                json!({"event":"drop","reason":"storage","family":family,"nas":nas})
            );
            return None;
        };
        eprintln!(
            "{}",
            json!({"event":"decision","trace_id":id,"nas":nas,"family":family,
            "identifier":trace.identifier,"decision":trace.decision(),"eap":trace.eap,"acct_status":trace.status})
        );
        self.cache
            .insert(key, id, response.wire.clone(), Replay::Plain);
        let binding = if opened {
            req.grant_id
                .zip(session_token)
                .map(|(grant, token)| radsec::SessionKey {
                    nas: nas.to_owned(),
                    grant: grant.to_owned(),
                    token,
                })
        } else {
            None
        };
        Some((
            id,
            radsec::Response {
                packet: response.wire,
                binding,
            },
        ))
    }
}

fn bind(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        sock.set_only_v6(true)?;
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    UdpSocket::from_std(sock.into())
}

fn listen(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        sock.set_only_v6(true)?;
    }
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(128)?;
    TcpListener::from_std(sock.into())
}

#[derive(Clone)]
enum TcpService {
    RadSec(Arc<radsec::Transport>, mpsc::Sender<radsec::Frame>, bool),
    Https(Arc<https::Transport>, mpsc::Sender<https::Job>),
}

fn start_listeners(
    listeners: &mut JoinSet<std::io::Result<()>>,
    addresses: &[SocketAddr],
    service: TcpService,
    limit: usize,
) -> Result<(), &'static str> {
    let slots = Arc::new(Semaphore::new(limit));
    for &addr in addresses {
        let listener = listen(addr).map_err(|err| {
            eprintln!(
                "{}",
                json!({"event":"bind_failed","listener":addr,"error":err.kind().to_string()})
            );
            "required listener unavailable"
        })?;
        listeners.spawn(accept_tcp(listener, service.clone(), slots.clone()));
    }
    Ok(())
}

async fn accept_tcp(
    listener: TcpListener,
    service: TcpService,
    slots: Arc<Semaphore>,
) -> std::io::Result<()> {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(connection) => connection,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let service = service.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let (event, result) = match service {
                TcpService::RadSec(transport, tx, track_sessions) => (
                    "radsec_closed",
                    transport.serve(stream, peer, tx, track_sessions).await,
                ),
                TcpService::Https(transport, tx) => (
                    transport.closed_event(),
                    transport.serve(stream, peer, tx).await,
                ),
            };
            if let Err(reason) = result {
                eprintln!("{}", json!({"event":event,"reason":reason}));
            }
        });
    }
}

pub fn run(path: &Path) -> Result<(), &'static str> {
    let config = Config::load(path)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|_| "runtime unavailable")?
        .block_on(serve(config))
}

async fn serve(config: Config) -> Result<(), &'static str> {
    #[cfg(unix)]
    let shutdown = {
        use tokio::signal::unix::{SignalKind, signal};
        let mut interrupt =
            signal(SignalKind::interrupt()).map_err(|_| "signal handler unavailable")?;
        let mut terminate =
            signal(SignalKind::terminate()).map_err(|_| "signal handler unavailable")?;
        async move {
            tokio::select! {_=interrupt.recv()=>{},_=terminate.recv()=>{}}
        }
    };
    #[cfg(not(unix))]
    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);
    let mut sockets = vec![];
    for (addrs, code) in [
        (&config.auth_bind, Code::AccessRequest),
        (&config.acct_bind, Code::AccountingRequest),
    ] {
        for &addr in addrs {
            sockets.push((bind(addr).map_err(|err| {
                eprintln!("{}",json!({"event":"bind_failed","listener":addr,"error":err.kind().to_string()}));
                "required listener unavailable"
            })?,code));
        }
    }
    let services = Services::load(&config)?;
    let mut listeners = JoinSet::new();
    let (tx, mut frames) = mpsc::channel(64);
    if let Some(transport) = &services.radsec {
        start_listeners(
            &mut listeners,
            &config.radsec.as_ref().unwrap().bind,
            TcpService::RadSec(transport.clone(), tx, !config.radsec_disconnect.is_empty()),
            64,
        )?;
    }
    let (requests, mut jobs) = mpsc::channel(16);
    if let Some(transport) = &services.enrollment {
        start_listeners(
            &mut listeners,
            &config.enrollment.as_ref().unwrap().bind,
            TcpService::Https(transport.clone(), requests.clone()),
            16,
        )?;
    }
    if let Some(transport) = &services.management {
        start_listeners(
            &mut listeners,
            &config.management.as_ref().unwrap().bind,
            TcpService::Https(transport.clone(), requests.clone()),
            16,
        )?;
    }
    if let Some(transport) = &services.console {
        start_listeners(
            &mut listeners,
            &config.console.as_ref().unwrap().bind,
            TcpService::Https(transport.clone(), requests),
            16,
        )?;
    }
    disconnect::start_control(&mut listeners, &config, services.radsec.clone())?;
    let mut handler = Handler::new(config, services)?;
    eprintln!(
        "{}",
        json!({
            "event": "ready",
            "tls_approval_version": handler.tls_approval_version,
            "management": handler.config.management.as_ref().map(|o| &o.bind),
            "console": handler.config.console.as_ref().filter(|o| o.managed()).map(|o| &o.bind),
            "enrollment": handler.config.enrollment.as_ref().map(|o| &o.bind),
            "radsec": handler.config.radsec.as_ref().map(|o| &o.bind),
            "auth": handler.config.auth_bind,
            "acct": handler.config.acct_bind,
            "eap_tls": handler.eap.is_some()
        })
    );
    let mut cursor = 0;
    let mut buf = [0; 65535];
    loop {
        // Rotate the first listener polled so a busy port cannot starve others.
        let next = poll_fn(|cx| {
            for offset in 0..sockets.len() {
                let i = (cursor + offset) % sockets.len();
                let mut b = ReadBuf::new(&mut buf);
                if let Poll::Ready(result) = sockets[i].0.poll_recv_from(cx, &mut b) {
                    return Poll::Ready(result.map(|peer| (i, peer, b.filled().len())));
                }
            }
            Poll::Pending
        });
        let (i, peer, n) = tokio::select! {
            _=&mut shutdown=>break,
            _=listeners.join_next(), if !listeners.is_empty()=>return Err("TCP listener failed"),
            Some(job)=jobs.recv()=>{handler.https(job);continue;},
            Some(frame)=frames.recv()=>{handler.frame(frame);continue;},
            result=next=>result.map_err(|_|"UDP receive failed")?,
        };
        cursor = (i + 1) % sockets.len();
        let (socket, code) = &sockets[i];
        if let Some((id, reply)) = handler.handle(i, *code, peer, &buf[..n]) {
            let sent = socket.send_to(&reply, peer).await.is_ok();
            eprintln!("{}", json!({"event":"send","trace_id":id,"sent":sent}));
        }
    }
    eprintln!("{}", json!({"event":"stopped"}));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_replay_window_and_expiration() {
        let mut cache = Cache::default();
        let key = |listener| Key {
            listener,
            peer: "[::1]:1010".parse().unwrap(),
            fingerprint: [0; 32],
        };
        for i in 0..=CAPACITY {
            cache.insert(key(i), 1, vec![], Replay::Plain);
        }
        assert!(!cache.replies.contains_key(&key(0)));
        assert_eq!(cache.replies.len(), CAPACITY);
        cache.expire(Instant::now() + TTL);
        assert!(cache.replies.is_empty());
        assert!(cache.order.is_empty());
    }
}
