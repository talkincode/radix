//! A one-use State binds each EAP response to an exchange and a verified NAS.
use crate::{
    config::EapConfig,
    fragments::{Fragments, Input},
    tls,
};
use radix_radius::VerifiedRequest;
use radix_store::{EapTrace, Identity, PolicySnapshot, Store, Transport};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const GLOBAL_LIMIT: usize = 256;
const NAS_LIMIT: usize = 32;
const MAX_ROUNDS: usize = 1024;
type State = [u8; 24];
type Result<T> = std::result::Result<T, &'static str>;

pub enum Replay {
    Plain,
    Challenge(State),
    Grant { id: String, not_after: u64 },
}

pub struct Reply {
    pub trace_id: i64,
    pub decision: &'static str,
    pub wire: Vec<u8>,
    pub replay: Replay,
}

pub struct Engine {
    pub(crate) server: tls::Server,
    timeout: Duration,
    size: usize,
    mode: String,
    live: HashMap<State, Exchange>,
}

struct Exchange {
    nas: String,
    radsec: bool,
    started: Instant,
    expected: u8,
    rounds: usize,
    phase: Phase,
    tls: tls::Session,
    fragments: Fragments,
}

enum Phase {
    Identity,
    Handshake,
    FinalAck(tls::Peer, PolicySnapshot),
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| "entropy_unavailable")?;
    Ok(bytes)
}

fn identity(peer: &tls::Peer) -> Identity<'_> {
    Identity {
        issuer_id: &peer.issuer_id,
        serial: &peer.serial,
        fingerprint: &peer.fingerprint,
    }
}

impl Exchange {
    fn challenge(&mut self, method: u8, payload: &[u8]) -> Vec<u8> {
        self.expected = self.expected.wrapping_add(1);
        let len = (5 + payload.len()) as u16;
        let mut request = vec![1, self.expected];
        request.extend(len.to_be_bytes());
        request.push(method);
        request.extend(payload);
        request
    }

    // None means a final empty EAP-TLS ACK has arrived. Only that transition
    // can reach the transactional authorization check below.
    fn advance(&mut self, eap: &[u8], db: &Store) -> Result<Option<Vec<u8>>> {
        self.rounds += 1;
        if self.rounds > MAX_ROUNDS {
            return Err("reject_round_limit");
        }
        if matches!(self.phase, Phase::Identity) {
            if eap.is_empty() && self.rounds == 1 {
                return Ok(Some(self.challenge(1, &[])));
            }
            if eap.get(4) != Some(&1) {
                return Err("reject_identity");
            }
            self.phase = Phase::Handshake;
            return Ok(Some(self.challenge(13, &[0x20])));
        }
        if eap.get(4) != Some(&13) {
            return Err("reject_method");
        }
        let input = self.fragments.receive(&eap[5..])?;
        let payload = match input {
            Input::Ack if self.fragments.pending() => self.fragments.next()?,
            Input::Ack if matches!(self.phase, Phase::FinalAck(..)) => return Ok(None),
            _ if matches!(self.phase, Phase::FinalAck(..)) => return Err("reject_final_ack"),
            Input::Ack => return Err("reject_unexpected_ack"),
            Input::More => vec![0],
            Input::Complete(bytes) => {
                let mut output = self.tls.receive(&bytes)?;
                if self.tls.ready() {
                    let peer = self.tls.identity()?;
                    let policy = db
                        .policy_snapshot_for_nas(&self.nas, &identity(&peer))
                        .map_err(|_| "storage")??;
                    if self.tls.is_tls13() {
                        output.extend(self.tls.protected_success()?);
                    }
                    self.phase = Phase::FinalAck(peer, policy);
                }
                self.fragments.send(output)?
            }
        };
        Ok(Some(self.challenge(13, &payload)))
    }

    fn finish(
        &self,
        req: &VerifiedRequest<'_>,
        secret: &[u8],
        db: &mut Store,
        t: &EapTrace<'_>,
        transport: Transport<'_>,
    ) -> Result<Reply> {
        let Phase::FinalAck(peer, policy) = &self.phase else {
            return Err("reject_tls_state");
        };
        if !self.tls.valid_now() {
            return Err("reject_expired");
        }
        let grant = format!("{:032x}", u128::from_be_bytes(random()?));
        let msk = Zeroizing::new(self.tls.msk()?);
        // Sign before committing so a size error cannot leave a grant. On
        // commit failure the response must reach neither the wire nor cache.
        let wire = req
            .accept_with_vlan(secret, self.expected, &grant, &msk, random()?, policy.vlan)
            .map_err(|_| "response")?;
        let trace_id = db
            .admit_checked_over(t, &identity(peer), &grant, *policy, transport)
            .map_err(|_| "storage")??;
        Ok(Reply {
            trace_id,
            decision: "accept",
            wire,
            replay: Replay::Grant {
                id: grant,
                not_after: peer.not_after,
            },
        })
    }
}

impl Engine {
    pub fn new(opts: &EapConfig) -> Result<Self> {
        Ok(Self {
            server: tls::Server::eap(
                &opts.ca_file,
                &opts.cert_file,
                &opts.key_file,
                &opts.post_quantum,
            )?,
            timeout: Duration::from_secs(opts.timeout_secs),
            mode: opts.post_quantum.clone(),
            size: opts.fragment_size,
            live: HashMap::new(),
        })
    }

    pub fn expire(&mut self, now: Instant) {
        self.live
            .retain(|_, e| now.duration_since(e.started) < self.timeout);
    }

    pub fn active(&self, state: &State) -> bool {
        self.live.contains_key(state)
    }

    fn take(&mut self, nas: &str, radsec: bool, req: &VerifiedRequest<'_>) -> Result<Exchange> {
        if let Some(raw) = req.state {
            let state: &State = raw.try_into().map_err(|_| "reject_state")?;
            let current = self.live.get(state).ok_or("reject_state")?;
            if current.nas != nas
                || current.radsec != radsec
                || req.eap.get(1) != Some(&current.expected)
            {
                return Err("reject_state");
            }
            return self.live.remove(state).ok_or("reject_state");
        }
        if !req.eap.is_empty() && req.eap.get(4) != Some(&1) {
            return Err("reject_state");
        }
        if self.live.len() >= GLOBAL_LIMIT
            || self.live.values().filter(|e| e.nas == nas).count() >= NAS_LIMIT
        {
            return Err("reject_capacity");
        }
        Ok(Exchange {
            nas: nas.to_owned(),
            radsec,
            started: Instant::now(),
            expected: req.eap.get(1).copied().unwrap_or(0),
            rounds: 0,
            phase: Phase::Identity,
            tls: self.server.start()?,
            fragments: Fragments::new(self.size),
        })
    }

    pub fn handle(
        &mut self,
        (nas, family): (&str, u8),
        transport: Transport<'_>,
        identifier: u8,
        req: &VerifiedRequest<'_>,
        secret: &[u8],
        db: &mut Store,
    ) -> Result<Reply> {
        let exchange = self.take(nas, matches!(transport, Transport::RadSec { .. }), req);
        let mut t = EapTrace {
            nas_id: nas,
            family,
            identifier,
            tls_version: None,
            tls_group: None,
            mode: &self.mode,
        };
        let result = exchange.and_then(|mut ex| {
            let step = ex.advance(&req.eap, db);
            t.tls_version = ex.tls.version();
            t.tls_group = ex.tls.group();
            match step? {
                Some(challenge) => {
                    let state = random()?;
                    if self.live.contains_key(&state) {
                        return Err("state_collision");
                    }
                    let wire = req
                        .challenge(secret, &state, &challenge)
                        .map_err(|_| "response")?;
                    let trace_id = db
                        .eap_trace_over(&t, "challenge", transport)
                        .map_err(|_| "storage")?;
                    self.live.insert(state, ex);
                    Ok(Reply {
                        trace_id,
                        decision: "challenge",
                        wire,
                        replay: Replay::Challenge(state),
                    })
                }
                None => ex.finish(req, secret, db, &t, transport),
            }
        });
        match result {
            Err(reason) if reason.starts_with("reject_") => {
                let wire = req.reject(secret).map_err(|_| "response")?;
                let trace_id = db
                    .eap_trace_over(&t, reason, transport)
                    .map_err(|_| "storage")?;
                Ok(Reply {
                    trace_id,
                    decision: reason,
                    wire,
                    replay: Replay::Plain,
                })
            }
            other => other,
        }
    }
}
