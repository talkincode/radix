//! Explicit operator dispatch of one Disconnect for an observed revoked session.
use crate::{
    config::{Config, UdpDisconnectConfig, hex32},
    radsec::SessionKey,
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

#[cfg(unix)]
#[path = "disconnect/local.rs"]
mod local;
#[cfg(unix)]
pub(crate) use local::start_control;

#[cfg(not(unix))]
pub(crate) fn start_control(
    _: &mut tokio::task::JoinSet<io::Result<()>>,
    config: &Config,
    _: Option<std::sync::Arc<crate::radsec::Transport>>,
) -> Result<(), &'static str> {
    if !config.radsec_disconnect.is_empty() {
        Err("RadSec Disconnect requires Unix")
    } else {
        Ok(())
    }
}

pub(crate) const USAGE: &str = "disconnect-session --config PATH [--transport udp|radsec]";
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

fn parse<T: DeserializeOwned>(raw: Zeroizing<Vec<u8>>) -> Result<T, &'static str> {
    serde_json::from_slice(&raw).map_err(|_| "unknown")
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

fn check(
    database: &Path,
    token: &[u8; 32],
    device: &str,
    key: &SessionKey,
) -> Result<(), &'static str> {
    let claim = SessionClaim {
        device_id: device,
        nas_id: &key.nas,
        grant_id: &key.grant,
        session_token: &key.token,
    };
    let store = Store::open_readonly(database).map_err(|_| "unavailable")?;
    match store.recheck_revoked_session(token, &claim) {
        Ok(true) => Ok(()),
        Ok(false) | Err(RevokeError::NotFound) => Err("ineligible"),
        Err(RevokeError::Forbidden) => Err("denied"),
        Err(RevokeError::Storage) => Err("unavailable"),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Wire {
    Udp,
    RadSec,
}

struct Target<'a> {
    nas: &'a str,
    identifier: &'a str,
    require_selectors: bool,
    wire: Wire,
}

struct Prepared {
    key: SessionKey,
    device: String,
    operator: Zeroizing<[u8; 32]>,
    request: DisconnectRequest,
}

fn prepare(
    database: &Path,
    target: Target<'_>,
    secret: &[u8],
    attempt: Attempt,
    mut exchange: impl FnMut(Option<Value>) -> Result<Zeroizing<Vec<u8>>, &'static str>,
) -> Result<Prepared, &'static str> {
    let operator = Zeroizing::new(hex32(Zeroizing::new(attempt.token).as_bytes()).ok_or("denied")?);
    let session = session_bytes(&Zeroizing::new(attempt.session)).ok_or("ineligible")?;
    if attempt.nas != target.nas
        || attempt.port.is_empty()
        || attempt.port.chars().any(char::is_control)
        || attempt.selectors.is_some() != target.require_selectors
    {
        return Err("ineligible");
    }
    let key = SessionKey {
        token: session::token(secret, &attempt.nas, &session),
        nas: attempt.nas,
        grant: attempt.grant,
    };
    check(database, &operator, &attempt.device, &key)?;

    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| "unavailable")?;
    let id = format!("{:032x}", u128::from_be_bytes(nonce));
    let observed: Observation = parse(exchange(Some(json!({"event":"observe","id":id})))?)?;
    if observed.id != id {
        return Err("unknown");
    }
    if observed.nas != key.nas
        || observed.nas_identifier != target.identifier
        || observed.grant != key.grant
        || observed.port != attempt.port
        || observed.selectors != attempt.selectors
        || session_bytes(&Zeroizing::new(observed.session)).as_ref() != Some(&session)
    {
        return Err("ineligible");
    }

    let identity = target.identifier.as_bytes();
    let selectors = attempt
        .selectors
        .as_ref()
        .map(|selectors| DisconnectSelectors {
            nas_port: selectors.nas_port,
            nas_port_id: &attempt.port,
            calling_station_id: &selectors.calling_station_id,
            user_name: &selectors.user_name,
        });
    let request = match (target.wire, selectors) {
        (Wire::RadSec, selectors) => {
            DisconnectRequest::new_radsec(nonce[0], identity, &session, nonce, selectors)
                .map_err(|_| "ineligible")?
        }
        (Wire::Udp, Some(selectors)) => DisconnectRequest::with_selectors(
            secret,
            nonce[0],
            identity,
            &session,
            Some(nonce),
            selectors,
        )
        .map_err(|_| "ineligible")?,
        (Wire::Udp, None) => {
            DisconnectRequest::new(secret, nonce[0], identity, &session, Some(nonce))
                .map_err(|_| "unavailable")?
        }
    };
    Ok(Prepared {
        key,
        device: attempt.device,
        operator,
        request,
    })
}

fn outcome(reply: DisconnectReply) -> &'static str {
    match reply {
        DisconnectReply::Ack => "ack",
        DisconnectReply::Nak => "nak",
    }
}

fn result_event(outcome: &'static str) -> Value {
    json!({"event":"result","outcome":outcome,"enforcement":"unknown"})
}

fn dispatch(
    config: &Config,
    targets: &[UdpDisconnectConfig],
    frames: &Frames,
) -> Result<&'static str, &'static str> {
    let first = frames
        .recv_timeout(OBSERVATION_TIMEOUT)
        .map_err(|_| "unknown")?;
    let attempt: Attempt = parse(first)?;
    let target = targets
        .iter()
        .find(|t| t.nas == attempt.nas)
        .ok_or("ineligible")?;
    let secret = config.nas_secret(&target.nas).ok_or("unavailable")?;
    let prepared = prepare(
        &config.database,
        Target {
            nas: &target.nas,
            identifier: &target.nas_identifier,
            require_selectors: target.require_accounting_selectors,
            wire: Wire::Udp,
        },
        secret,
        attempt,
        |event| {
            if let Some(event) = event {
                emit(event).map_err(|_| "unknown")?;
            }
            frames
                .recv_timeout(OBSERVATION_TIMEOUT)
                .map_err(|_| "unknown")
        },
    )?;
    let socket = UdpSocket::bind(target.bind).map_err(|_| "unavailable")?;
    socket.connect(target.endpoint).map_err(|_| "unavailable")?;
    socket
        .set_read_timeout(Some(REPLY_TIMEOUT))
        .map_err(|_| "unavailable")?;
    // Repeat the database check after observing the NAS. Leave the
    // transaction before network I/O and never resend an uncertain request.
    check(
        &config.database,
        &prepared.operator,
        &prepared.device,
        &prepared.key,
    )?;
    if socket
        .send(prepared.request.as_bytes())
        .map_err(|_| "unknown")?
        != prepared.request.as_bytes().len()
    {
        return Err("unknown");
    }
    let mut response = [0u8; 4097];
    let size = socket.recv(&mut response).map_err(|_| "unknown")?;
    prepared
        .request
        .verify_reply(secret, &response[..size])
        .map(outcome)
        .map_err(|_| "unknown")
}

pub(crate) fn run(args: &[OsString]) -> ExitCode {
    let (flag, path, wire) = match args {
        [flag, path] => (flag, path, Wire::Udp),
        [flag, path, option, wire] if option == "--transport" && wire == "udp" => {
            (flag, path, Wire::Udp)
        }
        [flag, path, option, wire] if option == "--transport" && wire == "radsec" => {
            (flag, path, Wire::RadSec)
        }
        _ => {
            eprintln!("Usage: {USAGE}");
            return ExitCode::from(2);
        }
    };
    if flag != "--config" || path.is_empty() || io::stdin().is_terminal() {
        eprintln!("Usage: {USAGE} with redirected standard input");
        return ExitCode::from(2);
    }
    let (config, targets) = match Config::load_with_disconnect(Path::new(path)) {
        Ok(config) => config,
        Err(reason) => {
            eprintln!("Disconnect configuration failed: {reason}");
            return ExitCode::FAILURE;
        }
    };
    if wire == Wire::RadSec {
        #[cfg(unix)]
        return local::run(&config);
        #[cfg(not(unix))]
        {
            eprintln!("RadSec Disconnect requires Unix");
            return ExitCode::FAILURE;
        }
    }
    if targets.is_empty() {
        eprintln!("UDP Disconnect requires explicit configuration");
        return ExitCode::FAILURE;
    }
    let outcome = dispatch(&config, &targets, &frames()).unwrap_or_else(|outcome| outcome);
    if emit(result_event(outcome)).is_ok() {
        ExitCode::SUCCESS
    } else {
        eprintln!("UDP Disconnect result output failed");
        ExitCode::FAILURE
    }
}
