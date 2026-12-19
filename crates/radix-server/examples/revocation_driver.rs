//! Single-attempt revocation rehearsal for tests/enforcement.py.
//! The only peer is a synthetic inventory on stdin/stdout. No control socket,
//! endpoint configuration, retransmission or queue consumption is implemented.
#[path = "../src/session.rs"]
mod session;

use radix_radius::{DisconnectEvidence, DisconnectReply};
use radix_store::{RevokeError, SessionClaim, Store};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;
use std::{
    io::{self, BufRead, Read, Write},
    path::Path,
    sync::mpsc::{Receiver, sync_channel},
    time::Duration,
};
use zeroize::Zeroizing;

const LIMIT: u64 = 4096;
const DEADLINE: Duration = Duration::from_millis(1500);
type Frames = Receiver<Zeroizing<Vec<u8>>>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    token: String,
    device: String,
    nas: String,
    session: String,
    grant: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    id: String,
    nas: String,
    session: String,
    grant: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    id: String,
    request: String,
    response: String,
}

// A stalled peer may stop mid-line. The reader never holds a database snapshot.
// A bounded channel keeps read-ahead bounded even when the peer misbehaves.
fn input() -> Frames {
    let (tx, rx) = sync_channel(1);
    std::thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        for _ in 0..3 {
            let mut bytes = Zeroizing::new(Vec::new());
            if stdin
                .by_ref()
                .take(LIMIT + 1)
                .read_until(b'\n', &mut bytes)
                .is_err()
                || bytes.len() > LIMIT as usize
                || !bytes.ends_with(b"\n")
                || tx.send(bytes).is_err()
            {
                break;
            }
        }
    });
    rx
}

fn receive<T: DeserializeOwned>(frames: &Frames) -> Option<T> {
    let line = frames.recv_timeout(DEADLINE).ok()?;
    if !line.trim_ascii_start().starts_with(b"{") {
        return None;
    }
    serde_json::from_slice(&line).ok()
}

fn exchange<T: DeserializeOwned>(frames: &Frames, event: &str) -> Option<(String, T)> {
    // Each phase has a fresh correlation ID. Late observations cannot be ACKs.
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).ok()?;
    let id = format!("{:032x}", u128::from_be_bytes(bytes));
    let mut out = io::stdout().lock();
    writeln!(out, "{}", json!({"event":event,"id":id})).ok()?;
    out.flush().ok()?;
    Some((id, receive(frames)?))
}

fn decode(hex: &str) -> Option<Zeroizing<Vec<u8>>> {
    if hex.is_empty()
        || !hex.len().is_multiple_of(2)
        || !hex.as_bytes().iter().all(u8::is_ascii_hexdigit)
    {
        return None;
    }
    let mut decoded = Zeroizing::new(Vec::with_capacity(hex.len() / 2));
    for i in (0..hex.len()).step_by(2) {
        decoded.push(u8::from_str_radix(&hex[i..i + 2], 16).ok()?);
    }
    Some(decoded)
}

fn check(store: &Store, token: &[u8; 32], claim: &SessionClaim<'_>) -> Result<(), &'static str> {
    match store.recheck_revoked_session(token, claim) {
        Ok(true) => Ok(()),
        Ok(false) | Err(RevokeError::NotFound) => Err("ineligible"),
        Err(RevokeError::Forbidden) => Err("denied"),
        Err(RevokeError::Storage) => Err("unavailable"),
    }
}

fn attempt(path: &Path, frames: &Frames, radsec: bool) -> Result<&'static str, &'static str> {
    let request: Attempt = receive(frames).ok_or("unknown")?;
    let token = decode(&Zeroizing::new(request.token)).ok_or("denied")?;
    let token = token.as_slice().try_into().map_err(|_| "denied")?;
    let session = decode(&Zeroizing::new(request.session)).ok_or("ineligible")?;
    if session.len() > 253 {
        return Err("ineligible");
    }
    let secret = Zeroizing::new(std::env::var("RADIX_TEST_SECRET").map_err(|_| "unavailable")?);
    if secret.len() < 16 {
        return Err("unavailable");
    }
    let claim = SessionClaim {
        device_id: &request.device,
        nas_id: &request.nas,
        grant_id: &request.grant,
        session_token: &session::token(secret.as_bytes(), &request.nas, &session),
    };
    let store = Store::open_readonly(path).map_err(|_| "unavailable")?;
    check(&store, token, &claim)?;
    let (id, peer) = exchange::<Observation>(frames, "observe").ok_or("unknown")?;
    if id != peer.id {
        return Err("unknown");
    }
    if peer.nas != request.nas
        || peer.grant != request.grant
        || decode(&Zeroizing::new(peer.session)).as_ref() != Some(&session)
    {
        return Err("ineligible");
    }
    // Release the first read snapshot before waiting for the peer. Recheck
    // current ownership and operator privileges before requesting a comparison.
    check(&store, token, &claim)?;
    let (id, reply) = exchange::<Reply>(frames, "compare_remove").ok_or("unknown")?;
    if id != reply.id {
        return Err("unknown");
    }
    let nonce = decode(&id).ok_or("unknown")?;
    let evidence = DisconnectEvidence {
        nas: request.nas.as_bytes(),
        session: &session,
        class: request.grant.as_bytes(),
        nonce: nonce.as_slice().try_into().map_err(|_| "unknown")?,
    };
    let sent = decode(&Zeroizing::new(reply.request)).ok_or("unknown")?;
    let received = decode(&Zeroizing::new(reply.response)).ok_or("unknown")?;
    // Select the expected profile at launch, never from a peer's reply.
    // The session token above always uses the private NAS key.
    let reply = if radsec {
        evidence.verify_radsec(&sent, &received)
    } else {
        evidence.verify(secret.as_bytes(), &sent, &received)
    };
    match reply {
        Ok(DisconnectReply::Ack) => Ok("ack"),
        Ok(DisconnectReply::Nak) => Ok("nak"),
        Err(_) => Err("unknown"),
    }
}

fn main() -> Result<(), &'static str> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [flag, path, options @ ..] = args.as_slice() else {
        return Err("expected --database PATH [--radsec]");
    };
    if flag != "--database" || path.is_empty() || !(options.is_empty() || options == ["--radsec"]) {
        return Err("expected --database PATH [--radsec]");
    }
    let outcome = attempt(Path::new(path), &input(), !options.is_empty()).unwrap_or_else(|e| e);
    let result = json!({"event":"result","outcome":outcome,"enforcement":"unknown"});
    writeln!(io::stdout().lock(), "{result}").map_err(|_| "result output failed")
}
