//! Explicit operator dispatch of one UDP Disconnect for an observed revoked session.
use crate::{
    config::{Config, UdpDisconnectConfig, hex32},
    service::session,
};
use radix_radius::{DisconnectReply, DisconnectRequest, DisconnectSelectors};
use radix_store::{RevokeError, SessionClaim, Store};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    io::{self, BufRead, IsTerminal, Read, Write},
    net::UdpSocket,
    num::NonZeroU32,
    path::Path,
    process::ExitCode,
    sync::mpsc::{Receiver, sync_channel},
    time::Duration,
};
use zeroize::Zeroizing;

pub(crate) const USAGE: &str = "disconnect-session --config PATH";
const FRAME_LIMIT: u64 = 4096;
const OBSERVATION_TIMEOUT: Duration = Duration::from_secs(5);
const REPLY_TIMEOUT: Duration = Duration::from_secs(2);
type Frames = Receiver<Zeroizing<Vec<u8>>>;

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct AccountingSelectors {
    nas_port: NonZeroU32,
    calling_station_id: String,
    user_name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    token: String,
    device: String,
    nas: String,
    session: String,
    grant: String,
    port: String,
    selectors: Option<AccountingSelectors>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    id: String,
    nas: String,
    nas_identifier: String,
    session: String,
    grant: String,
    port: String,
    selectors: Option<AccountingSelectors>,
}

fn frames() -> Frames {
    let (send, receive) = sync_channel(1);
    std::thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        for _ in 0..2 {
            let mut line = Zeroizing::new(Vec::new());
            if stdin
                .by_ref()
                .take(FRAME_LIMIT + 1)
                .read_until(b'\n', &mut line)
                .is_err()
                || line.len() > FRAME_LIMIT as usize
                || !line.ends_with(b"\n")
                || send.send(line).is_err()
            {
                break;
            }
        }
    });
    receive
}

fn receive<T: DeserializeOwned>(frames: &Frames) -> Option<T> {
    let raw = frames.recv_timeout(OBSERVATION_TIMEOUT).ok()?;
    serde_json::from_slice(&raw).ok()
}

fn emit(event: Value) -> io::Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "{event}")?;
    out.flush()
}

fn session_bytes(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    if !(1..=253).contains(&pairs.len()) || !remainder.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|pair| {
            if !pair.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            u8::from_str_radix(str::from_utf8(pair).ok()?, 16).ok()
        })
        .collect::<Option<Vec<_>>>()
        .map(Zeroizing::new)
}

fn check(store: &Store, token: &[u8; 32], claim: &SessionClaim<'_>) -> Result<(), &'static str> {
    match store.recheck_revoked_session(token, claim) {
        Ok(true) => Ok(()),
        Ok(false) | Err(RevokeError::NotFound) => Err("ineligible"),
        Err(RevokeError::Forbidden) => Err("denied"),
        Err(RevokeError::Storage) => Err("unavailable"),
    }
}

fn dispatch(
    config: &Config,
    target: &UdpDisconnectConfig,
    frames: &Frames,
) -> Result<&'static str, &'static str> {
    let attempt: Attempt = receive(frames).ok_or("unknown")?;
    let token = Zeroizing::new(hex32(Zeroizing::new(attempt.token).as_bytes()).ok_or("denied")?);
    let session = session_bytes(&Zeroizing::new(attempt.session)).ok_or("ineligible")?;
    if attempt.nas != target.nas
        || attempt.port.is_empty()
        || attempt.port.chars().any(char::is_control)
        || attempt.selectors.is_some() != target.require_accounting_selectors
    {
        return Err("ineligible");
    }
    let secret = config.nas_secret(&target.nas).ok_or("unavailable")?;
    let claim = SessionClaim {
        device_id: &attempt.device,
        nas_id: &attempt.nas,
        grant_id: &attempt.grant,
        session_token: &session::token(secret, &attempt.nas, &session),
    };
    let store = Store::open_readonly(&config.database).map_err(|_| "unavailable")?;
    check(&store, &token, &claim)?;

    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| "unavailable")?;
    let id = format!("{:032x}", u128::from_be_bytes(nonce));
    emit(json!({"event":"observe","id":id})).map_err(|_| "unknown")?;
    let observed: Observation = receive(frames).ok_or("unknown")?;
    if observed.id != id {
        return Err("unknown");
    }
    if observed.nas != attempt.nas
        || observed.nas_identifier != target.nas_identifier
        || observed.grant != attempt.grant
        || observed.port != attempt.port
        || observed.selectors != attempt.selectors
        || session_bytes(&Zeroizing::new(observed.session)).as_ref() != Some(&session)
    {
        return Err("ineligible");
    }

    let nas_identifier = target.nas_identifier.as_bytes();
    let request = match attempt.selectors {
        Some(selectors) => DisconnectRequest::with_selectors(
            secret,
            nonce[0],
            nas_identifier,
            &session,
            Some(nonce),
            DisconnectSelectors {
                nas_port: selectors.nas_port,
                nas_port_id: &attempt.port,
                calling_station_id: &selectors.calling_station_id,
                user_name: &selectors.user_name,
            },
        )
        .map_err(|_| "ineligible")?,
        None => DisconnectRequest::new(secret, nonce[0], nas_identifier, &session, Some(nonce))
            .map_err(|_| "unavailable")?,
    };
    let socket = UdpSocket::bind(target.bind).map_err(|_| "unavailable")?;
    socket.connect(target.endpoint).map_err(|_| "unavailable")?;
    socket
        .set_read_timeout(Some(REPLY_TIMEOUT))
        .map_err(|_| "unavailable")?;
    // Repeat the database check after the independent observation. Leave the
    // transaction before network I/O and never resend an uncertain request.
    check(&store, &token, &claim)?;
    if socket.send(request.as_bytes()).map_err(|_| "unknown")? != request.as_bytes().len() {
        return Err("unknown");
    }
    let mut response = [0u8; 4097];
    let size = socket.recv(&mut response).map_err(|_| "unknown")?;
    match request.verify_reply(secret, &response[..size]) {
        Ok(DisconnectReply::Ack) => Ok("ack"),
        Ok(DisconnectReply::Nak) => Ok("nak"),
        Err(_) => Err("unknown"),
    }
}

pub(crate) fn run(args: &[OsString]) -> ExitCode {
    let [flag, path] = args else {
        eprintln!("Usage: {USAGE}");
        return ExitCode::from(2);
    };
    if flag != "--config" || path.is_empty() || io::stdin().is_terminal() {
        eprintln!("Usage: {USAGE} with redirected standard input");
        return ExitCode::from(2);
    }
    let (config, target) = match Config::load_with_disconnect(Path::new(path)) {
        Ok(config) => config,
        Err(reason) => {
            eprintln!("UDP Disconnect configuration failed: {reason}");
            return ExitCode::FAILURE;
        }
    };
    let Some(target) = target else {
        eprintln!("UDP Disconnect requires explicit configuration");
        return ExitCode::FAILURE;
    };
    let outcome = dispatch(&config, &target, &frames()).unwrap_or_else(|outcome| outcome);
    if emit(json!({"event":"result","outcome":outcome,"enforcement":"unknown"})).is_ok() {
        ExitCode::SUCCESS
    } else {
        eprintln!("UDP Disconnect result output failed");
        ExitCode::FAILURE
    }
}
