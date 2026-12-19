//! RADIUS over mutually authenticated TLS. The source address is transport
//! evidence only. The verified certificate pin selects the NAS.
use crate::{config::RadSecConfig, tls};
use radix_radius::{Code, DisconnectReply, DisconnectRequest, Packet};
use rustls::ProtocolVersion;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    time::{Instant, sleep_until, timeout, timeout_at},
};
use tokio_rustls::TlsAcceptor;

const HANDSHAKE: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_secs(300);
const FRAME: Duration = Duration::from_secs(10);
const DISPATCH: Duration = Duration::from_secs(10);
const WRITE: Duration = Duration::from_secs(10);
const DISCONNECT: Duration = Duration::from_secs(5);
const MAX_SESSION_KEYS: usize = 1024;
const DISCONNECT_ACK: u8 = 41;
const DISCONNECT_NAK: u8 = 42;

type Result<T> = std::result::Result<T, &'static str>;

pub struct Transport {
    pub(crate) server: tls::Server,
    pins: HashMap<[u8; 32], String>,
    affinities: Mutex<Registry>,
}

/// Route only to the stream that opened this verified accounting binding.
#[derive(Clone, Eq, PartialEq)]
pub struct SessionKey {
    pub nas: String,
    pub grant: String,
    pub token: [u8; 32],
}

struct Control {
    key: SessionKey,
    request: DisconnectRequest,
    recheck: Box<dyn FnOnce() -> Result<()> + Send>,
    deadline: Instant,
    reply: oneshot::Sender<Result<DisconnectReply>>,
    _slot: OwnedSemaphorePermit,
}

struct StreamEntry {
    keys: VecDeque<SessionKey>,
    sender: mpsc::Sender<Control>,
    slot: Arc<Semaphore>,
}

#[derive(Default)]
struct Registry {
    next_id: u64,
    streams: HashMap<u64, StreamEntry>,
}

impl Registry {
    fn resolve(&self, key: &SessionKey) -> Result<(u64, &StreamEntry)> {
        let mut matches = self
            .streams
            .iter()
            .filter(|(_, stream)| stream.keys.contains(key));
        let Some((&id, stream)) = matches.next() else {
            return Err("unavailable");
        };
        if matches.next().is_some() {
            return Err("ineligible");
        }
        Ok((id, stream))
    }
}

struct StreamRegistration<'a> {
    registry: &'a Mutex<Registry>,
    id: u64,
}

impl StreamRegistration<'_> {
    fn remember(&self, key: SessionKey) -> Result<()> {
        let mut registry = self
            .registry
            .lock()
            .map_err(|_| "radsec_registry_unavailable")?;
        let stream = registry
            .streams
            .get_mut(&self.id)
            .ok_or("radsec_registry_unavailable")?;
        if stream.keys.len() == MAX_SESSION_KEYS {
            stream.keys.pop_front();
        }
        stream.keys.push_back(key);
        Ok(())
    }

    fn owns(&self, key: &SessionKey) -> Result<()> {
        let registry = self.registry.lock().map_err(|_| "unavailable")?;
        let (id, _) = registry.resolve(key)?;
        (id == self.id).then_some(()).ok_or("ineligible")
    }
}

impl Drop for StreamRegistration<'_> {
    fn drop(&mut self) {
        if let Ok(mut registry) = self.registry.lock() {
            registry.streams.remove(&self.id);
        }
    }
}

/// Only authenticated connections may submit frames to the shared writer.
/// Keep the outer TLS evidence distinct from any inner EAP-TLS handshake.
pub struct Frame {
    pub validity: tls::Window,
    pub nas: String,
    pub peer: SocketAddr,
    pub version: &'static str,
    pub group: &'static str,
    pub packet: Vec<u8>,
    pub track_sessions: bool,
    pub reply: oneshot::Sender<Option<Response>>,
}

pub struct Response {
    pub packet: Vec<u8>,
    pub binding: Option<SessionKey>,
}

struct Connection<'a> {
    validity: tls::Window,
    nas: &'a str,
    peer: SocketAddr,
    version: &'static str,
    group: &'static str,
    sender: mpsc::Sender<Frame>,
}

impl Connection<'_> {
    async fn respond(
        &self,
        writer: &mut (impl AsyncWrite + Unpin),
        packet: Vec<u8>,
        registration: Option<&StreamRegistration<'_>>,
    ) -> Result<()> {
        if let Some(response) = self.response(packet, registration.is_some()).await? {
            self.validity.check()?;
            write_frame(writer, &response.packet).await?;
            if let (Some(registration), Some(binding)) = (registration, response.binding) {
                registration.remember(binding)?;
            }
        }
        Ok(())
    }

    async fn response(&self, packet: Vec<u8>, track_sessions: bool) -> Result<Option<Response>> {
        self.validity.check()?;
        let permit = timeout(DISPATCH, self.sender.reserve())
            .await
            .map_err(|_| "radsec_queue_timeout")?
            .map_err(|_| "radsec_writer_closed")?;
        self.validity.check()?;
        let (reply, receiver) = oneshot::channel();
        permit.send(Frame {
            validity: self.validity,
            nas: self.nas.to_owned(),
            peer: self.peer,
            version: self.version,
            group: self.group,
            packet,
            track_sessions,
            reply,
        });
        timeout(DISPATCH, receiver)
            .await
            .map_err(|_| "radsec_reply_timeout")?
            .map_err(|_| "radsec_writer_closed")
    }
}

impl Transport {
    pub fn new(options: &RadSecConfig, pins: HashMap<[u8; 32], String>) -> Result<Self> {
        if pins.is_empty() || pins.values().any(String::is_empty) {
            return Err("radsec_no_registered_peer");
        }
        let server = tls::Server::load(
            &options.ca_file,
            &options.cert_file,
            &options.key_file,
            &options.post_quantum,
        )?;
        Ok(Self {
            server,
            pins,
            affinities: Mutex::default(),
        })
    }

    pub async fn disconnect(
        &self,
        key: SessionKey,
        request: DisconnectRequest,
        recheck: impl FnOnce() -> Result<()> + Send + 'static,
    ) -> Result<DisconnectReply> {
        let deadline = Instant::now() + DISCONNECT;
        let (reply, result) = oneshot::channel();
        {
            let registry = self.affinities.lock().map_err(|_| "unavailable")?;
            let (_, stream) = registry.resolve(&key)?;
            let slot = stream
                .slot
                .clone()
                .try_acquire_owned()
                .map_err(|_| "unavailable")?;
            stream
                .sender
                .try_send(Control {
                    key,
                    request,
                    recheck: Box::new(recheck),
                    deadline,
                    reply,
                    _slot: slot,
                })
                .map_err(|_| "unavailable")?;
        }
        timeout_at(deadline, result)
            .await
            .map_err(|_| "unknown")?
            .map_err(|_| "unknown")?
    }

    fn register(&self, sender: mpsc::Sender<Control>) -> Result<StreamRegistration<'_>> {
        let mut registry = self
            .affinities
            .lock()
            .map_err(|_| "radsec_registry_unavailable")?;
        let id = registry.next_id;
        registry.next_id = id.checked_add(1).ok_or("radsec_registry_unavailable")?;
        registry.streams.insert(
            id,
            StreamEntry {
                keys: VecDeque::new(),
                sender,
                slot: Arc::new(Semaphore::new(1)),
            },
        );
        Ok(StreamRegistration {
            registry: &self.affinities,
            id,
        })
    }

    pub async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        peer: SocketAddr,
        sender: mpsc::Sender<Frame>,
        track_sessions: bool,
    ) -> Result<()> {
        self.server.check()?;
        let acceptor = TlsAcceptor::from(self.server.config());
        let mut stream = timeout(HANDSHAKE, acceptor.accept(stream))
            .await
            .map_err(|_| "radsec_handshake_timeout")?
            .map_err(|_| "radsec_handshake_failed")?;
        let (_, session) = stream.get_ref();
        let chain = session
            .peer_certificates()
            .ok_or("radsec_missing_certificate")?;
        let validity = self.server.validity().with_client(chain)?;
        let pin: [u8; 32] = Sha256::digest(&chain[0]).into();
        let nas = self.pins.get(&pin).ok_or("radsec_unregistered_peer")?;
        let version = match session.protocol_version() {
            Some(ProtocolVersion::TLSv1_2) => "TLS1.2",
            Some(ProtocolVersion::TLSv1_3) => "TLS1.3",
            _ => return Err("radsec_tls_version"),
        };
        let group = session
            .negotiated_key_exchange_group()
            .and_then(|g| g.name().as_str())
            .ok_or("radsec_tls_group")?;

        let connection = Connection {
            validity,
            nas,
            peer,
            version,
            group,
            sender,
        };
        if track_sessions {
            let (commands, control) = mpsc::channel(1);
            let registration = self.register(commands)?;
            return serve_controlled(stream, connection, registration, control).await;
        }

        // One outstanding request per connection bounds queue pressure and
        // leaves the next frame in the stream until the reply has been sent.
        while let Some(packet) = read_frame(&mut stream, false).await? {
            connection.respond(&mut stream, packet, None).await?;
        }
        shutdown(&mut stream).await
    }
}

struct Pending {
    request: DisconnectRequest,
    deadline: Instant,
    reply: oneshot::Sender<Result<DisconnectReply>>,
    _slot: OwnedSemaphorePermit,
}

async fn send_control(
    writer: &mut (impl AsyncWrite + Unpin),
    validity: tls::Window,
    registration: &StreamRegistration<'_>,
    control: Control,
) -> Result<Option<Pending>> {
    if control.reply.is_closed() || Instant::now() >= control.deadline {
        return Ok(None);
    }
    let check = validity
        .check()
        .map_err(|_| "unavailable")
        .and_then(|()| registration.owns(&control.key))
        .and_then(|()| (control.recheck)());
    if let Err(reason) = check {
        let _ = control.reply.send(Err(reason));
        return Ok(None);
    }
    if Instant::now() >= control.deadline || control.reply.is_closed() {
        return Ok(None);
    }
    validity.check()?;
    timeout_at(
        control.deadline,
        write_frame(writer, control.request.as_bytes()),
    )
    .await
    .map_err(|_| "radsec_disconnect_timeout")??;
    Ok(Some(Pending {
        request: control.request,
        deadline: control.deadline,
        reply: control.reply,
        _slot: control._slot,
    }))
}

async fn serve_controlled<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    connection: Connection<'_>,
    registration: StreamRegistration<'_>,
    mut commands: mpsc::Receiver<Control>,
) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (packets, mut incoming) = mpsc::channel(1);
    // The reader owns the frame in progress even when the writer accepts a
    // control request. Cancel it only when the connection is closing.
    let pump = async move {
        loop {
            let frame = read_frame(&mut reader, true).await;
            let terminal = !matches!(frame, Ok(Some(_)));
            if packets.send(frame).await.is_err() || terminal {
                break;
            }
        }
    };
    let exchange = async {
        let mut pending = None::<Pending>;
        loop {
            let deadline = pending.as_ref().map(|attempt| attempt.deadline);
            tokio::select! {
                Some(command) = commands.recv(), if pending.is_none() => {
                    pending = send_control(&mut writer, connection.validity, &registration, command).await?;
                }
                () = async {
                    if let Some(deadline) = deadline { sleep_until(deadline).await }
                }, if deadline.is_some() => return Err("radsec_disconnect_timeout"),
                frame = incoming.recv() => {
                    let Some(packet) = frame.ok_or("radsec_read_failed")?? else {
                        return shutdown(&mut writer).await;
                    };
                    if matches!(packet[0], DISCONNECT_ACK | DISCONNECT_NAK) {
                        connection.validity.check()?;
                        let attempt = pending.take().ok_or("radsec_unexpected_code")?;
                        if Instant::now() >= attempt.deadline {
                            return Err("radsec_disconnect_timeout");
                        }
                        let reply = attempt.request.verify_radsec_reply(&packet)
                            .map_err(|_| "radsec_disconnect_invalid_reply")?;
                        let _ = attempt.reply.send(Ok(reply));
                    } else {
                        let respond = connection.respond(&mut writer, packet, Some(&registration));
                        if let Some(deadline) = deadline {
                            timeout_at(deadline, respond).await.map_err(|_| "radsec_disconnect_timeout")??;
                        } else {
                            respond.await?;
                        }
                    }
                }
            }
        }
    };
    tokio::pin!(exchange);
    tokio::select! {
        result = &mut exchange => result,
        () = pump => exchange.await,
    }
}

async fn write_frame(writer: &mut (impl AsyncWrite + Unpin), packet: &[u8]) -> Result<()> {
    timeout(WRITE, async {
        writer.write_all(packet).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| "radsec_write_timeout")?
    .map_err(|_| "radsec_write_failed")
}

async fn shutdown(writer: &mut (impl AsyncWrite + Unpin)) -> Result<()> {
    // A peer that sent close_notify should see a clean TLS end as well.
    timeout(WRITE, writer.shutdown())
        .await
        .map_err(|_| "radsec_write_timeout")?
        .map_err(|_| "radsec_write_failed")
}

// RFC 6613 framing uses the RADIUS Length field. A clean close is legal only
// between packets. Apply a single deadline from the first byte to the last.
async fn read_frame(
    reader: &mut (impl AsyncRead + Unpin),
    control: bool,
) -> Result<Option<Vec<u8>>> {
    let mut header = [0; 4];
    let read = timeout(IDLE, reader.read(&mut header[..1]))
        .await
        .map_err(|_| "radsec_idle_timeout")?
        .map_err(|_| "radsec_read_failed")?;
    if read == 0 {
        return Ok(None);
    }
    timeout(FRAME, async {
        reader
            .read_exact(&mut header[1..])
            .await
            .map_err(|_| "radsec_truncated_header")?;
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        if !(20..=4096).contains(&length) {
            return Err("radsec_invalid_length");
        }
        let mut packet = vec![0; length];
        packet[..4].copy_from_slice(&header);
        reader
            .read_exact(&mut packet[4..])
            .await
            .map_err(|_| "radsec_truncated_packet")?;
        if control && matches!(packet[0], DISCONNECT_ACK | DISCONNECT_NAK) {
            return Ok(Some(packet));
        }
        match Packet::decode(&packet)
            .map_err(|_| "radsec_invalid_packet")?
            .code
        {
            Code::AccessRequest | Code::AccountingRequest => Ok(Some(packet)),
            _ => Err("radsec_unexpected_code"),
        }
    })
    .await
    .map_err(|_| "radsec_frame_timeout")?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn framing_survives_split_and_coalesced_requests() {
        let (mut tx, mut rx) = tokio::io::duplex(7);
        let mut auth = vec![0; 20];
        auth[0] = 1;
        auth[3] = 20;
        let mut acct = auth.clone();
        acct[0] = 4;
        let bytes = [auth.clone(), acct.clone()].concat();
        let task = tokio::spawn(async move { tx.write_all(&bytes).await.unwrap() });
        assert_eq!(read_frame(&mut rx, false).await.unwrap(), Some(auth));
        assert_eq!(read_frame(&mut rx, false).await.unwrap(), Some(acct));
        assert_eq!(read_frame(&mut rx, false).await.unwrap(), None);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn invalid_streams_fail_before_dispatch() {
        for (input, reason) in [
            (vec![1], "radsec_truncated_header"),
            (vec![1, 2, 0, 19], "radsec_invalid_length"),
            (vec![1, 2, 16, 1], "radsec_invalid_length"),
            (vec![1, 2, 0, 20], "radsec_truncated_packet"),
            (
                [&[1, 2, 0, 22][..], &[0; 18]].concat(),
                "radsec_invalid_packet",
            ),
            (
                [&[2, 2, 0, 20][..], &[0; 16]].concat(),
                "radsec_unexpected_code",
            ),
        ] {
            assert_eq!(read_frame(&mut input.as_slice(), false).await, Err(reason));
        }
    }
}
