//! RADIUS over mutually authenticated TLS. The source address is transport
//! evidence only. The verified certificate pin selects the NAS.
use crate::{config::RadSecConfig, tls};
use radix_radius::{Code, Packet};
use rustls::ProtocolVersion;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, oneshot},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

const HANDSHAKE: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_secs(300);
const FRAME: Duration = Duration::from_secs(10);
const DISPATCH: Duration = Duration::from_secs(10);
const WRITE: Duration = Duration::from_secs(10);

type Result<T> = std::result::Result<T, &'static str>;

pub struct Transport {
    acceptor: TlsAcceptor,
    pins: HashMap<[u8; 32], String>,
    validity: tls::Window,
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
    pub reply: oneshot::Sender<Option<Vec<u8>>>,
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
            acceptor: TlsAcceptor::from(server.config()),
            pins,
            validity: server.validity(),
        })
    }

    pub async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        peer: SocketAddr,
        sender: mpsc::Sender<Frame>,
    ) -> Result<()> {
        self.validity.check()?;
        let mut stream = timeout(HANDSHAKE, self.acceptor.accept(stream))
            .await
            .map_err(|_| "radsec_handshake_timeout")?
            .map_err(|_| "radsec_handshake_failed")?;
        let (_, session) = stream.get_ref();
        let chain = session
            .peer_certificates()
            .ok_or("radsec_missing_certificate")?;
        let validity = self.validity.with_client(chain)?;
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

        // One outstanding request per connection bounds queue pressure and
        // leaves the next frame in the stream until the reply has been sent.
        while let Some(packet) = read_frame(&mut stream).await? {
            validity.check()?;
            let permit = timeout(DISPATCH, sender.reserve())
                .await
                .map_err(|_| "radsec_queue_timeout")?
                .map_err(|_| "radsec_writer_closed")?;
            validity.check()?;
            let (reply, receiver) = oneshot::channel();
            permit.send(Frame {
                validity,
                nas: nas.clone(),
                peer,
                version,
                group,
                packet,
                reply,
            });
            let response = timeout(DISPATCH, receiver)
                .await
                .map_err(|_| "radsec_reply_timeout")?
                .map_err(|_| "radsec_writer_closed")?;
            if let Some(response) = response {
                validity.check()?;
                timeout(WRITE, async {
                    stream.write_all(&response).await?;
                    stream.flush().await
                })
                .await
                .map_err(|_| "radsec_write_timeout")?
                .map_err(|_| "radsec_write_failed")?;
            }
        }
        // A peer that sent close_notify should see a clean TLS end as well.
        timeout(WRITE, stream.shutdown())
            .await
            .map_err(|_| "radsec_write_timeout")?
            .map_err(|_| "radsec_write_failed")
    }
}

// RFC 6613 framing uses the RADIUS Length field. A clean close is legal only
// between packets. Apply a single deadline from the first byte to the last.
async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> Result<Option<Vec<u8>>> {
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
        assert_eq!(read_frame(&mut rx).await.unwrap(), Some(auth));
        assert_eq!(read_frame(&mut rx).await.unwrap(), Some(acct));
        assert_eq!(read_frame(&mut rx).await.unwrap(), None);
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
            assert_eq!(read_frame(&mut input.as_slice()).await, Err(reason));
        }
    }
}
