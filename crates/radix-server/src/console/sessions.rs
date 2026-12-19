//! Bounded, process-local sessions tied to the origin and any verified client certificate.
use super::{Action, Page};
use radix_store::{
    ConsoleOperator, ConsoleRole, OperatorAccess, OperatorAccount, OperatorAuth, OperatorLevel,
};
use std::{
    collections::HashMap,
    fmt::Write,
    net::IpAddr,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const MAX_SESSIONS: usize = 256;
const MAX_OPERATOR_SESSIONS: usize = 8;
const MAX_REVIEWS: usize = 8;
const LOGIN_WINDOW: Duration = Duration::from_secs(5 * 60);
const REVIEW_WINDOW: Duration = Duration::from_secs(5 * 60);
const IDLE_WINDOW: Duration = Duration::from_secs(15 * 60);
const MAX_AGE: Duration = Duration::from_secs(4 * 60 * 60);

pub(super) fn secret() -> Option<Zeroizing<[u8; 32]>> {
    let mut bytes = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *bytes).ok()?;
    Some(bytes)
}

pub(super) fn hex(bytes: &[u8; 32]) -> Zeroizing<String> {
    let mut hex = Zeroizing::new(String::with_capacity(64));
    for byte in bytes {
        write!(hex, "{byte:02x}").expect("write to string");
    }
    hex
}

#[derive(Clone)]
pub(super) struct Peer {
    pub(super) fingerprint: Option<[u8; 32]>,
    pub(super) host: String,
    pub(super) not_after: u64,
    pub(super) remote: IpAddr,
}

#[derive(Clone)]
pub(super) struct Identity {
    credential: Credential,
    pub(super) operator: ConsoleOperator,
    pub(super) access: OperatorAccess,
}

#[derive(Clone)]
enum Credential {
    Token(Zeroizing<[u8; 32]>),
    Browser(i64),
}

impl Identity {
    pub(super) fn legacy(token: Zeroizing<[u8; 32]>, operator: ConsoleOperator) -> Self {
        let level = match operator.role {
            ConsoleRole::Admin => OperatorLevel::Admin,
            ConsoleRole::Viewer => OperatorLevel::Viewer,
        };
        Self {
            credential: Credential::Token(token),
            operator,
            access: OperatorAccess::standard(level),
        }
    }

    pub(super) fn browser(account: OperatorAccount) -> Self {
        Self {
            credential: Credential::Browser(account.revision),
            operator: ConsoleOperator {
                id: account.id,
                role: account.role,
            },
            access: account.access,
        }
    }

    pub(super) fn managed(&self) -> bool {
        matches!(self.credential, Credential::Browser(_))
    }

    pub(super) fn auth(&self) -> OperatorAuth<'_> {
        match &self.credential {
            Credential::Token(token) => OperatorAuth::Token(token),
            Credential::Browser(revision) => OperatorAuth::Browser {
                id: &self.operator.id,
                revision: *revision,
            },
        }
    }
}

#[derive(Clone)]
pub(super) struct Proof {
    pub(super) id: [u8; 32],
    pub(super) peer: Peer,
}

struct Pending {
    expiry: Instant,
    action: Action,
}

struct Session {
    fingerprint: Option<[u8; 32]>,
    host: String,
    remote: IpAddr,
    created: Instant,
    used: Instant,
    csrf: Zeroizing<[u8; 32]>,
    identity: Option<Identity>,
    pending: HashMap<[u8; 32], Pending>,
    notice: Option<(Page, String, &'static str)>,
}

impl Session {
    fn valid(&self, now: Instant) -> bool {
        if self.identity.is_some() {
            now.duration_since(self.created) < MAX_AGE
                && now.duration_since(self.used) < IDLE_WINDOW
        } else {
            now.duration_since(self.created) < LOGIN_WINDOW
        }
    }

    fn matches(&self, peer: &Peer) -> bool {
        self.fingerprint == peer.fingerprint
            && self.host == peer.host
            && (self.identity.is_some() || self.fingerprint.is_some() || self.remote == peer.remote)
    }
}

#[derive(Default)]
pub(super) struct Sessions(HashMap<[u8; 32], Session>);

impl Sessions {
    fn get(&mut self, proof: &Proof) -> Option<&mut Session> {
        let now = Instant::now();
        let session = self.0.get_mut(&proof.id)?;
        if !session.valid(now) || !session.matches(&proof.peer) {
            return None;
        }
        Some(session)
    }

    fn insert(
        &mut self,
        peer: &Peer,
        identity: Option<Identity>,
    ) -> Option<([u8; 32], Zeroizing<[u8; 32]>)> {
        let now = Instant::now();
        self.0.retain(|_, entry| entry.valid(now));
        if self.0.len() >= MAX_SESSIONS {
            return None;
        }
        let id = *secret()?;
        if self.0.contains_key(&id) {
            return None;
        }
        let csrf = secret()?;
        self.0.insert(
            id,
            Session {
                fingerprint: peer.fingerprint,
                host: peer.host.clone(),
                remote: peer.remote,
                created: now,
                used: now,
                csrf: csrf.clone(),
                identity,
                pending: HashMap::new(),
                notice: None,
            },
        );
        Some((id, csrf))
    }

    pub(super) fn bootstrap(
        &mut self,
        proof: Option<&Proof>,
        peer: &Peer,
    ) -> Option<([u8; 32], Zeroizing<[u8; 32]>)> {
        if let Some(proof) = proof
            && let Some(session) = self.get(proof)
            && session.identity.is_none()
        {
            return Some((proof.id, session.csrf.clone()));
        }
        // Bound outstanding login pages for each authenticated client.
        if self
            .0
            .values()
            .filter(|entry| {
                entry.identity.is_none() && entry.matches(peer) && entry.valid(Instant::now())
            })
            .count()
            >= 8
        {
            return None;
        }
        self.insert(peer, None)
    }

    pub(super) fn csrf(&mut self, proof: &Proof, supplied: &[u8; 32]) -> bool {
        self.get(proof)
            .is_some_and(|session| bool::from(session.csrf.ct_eq(supplied)))
    }

    pub(super) fn pending_login(&mut self, proof: &Proof) -> bool {
        self.get(proof)
            .is_some_and(|session| session.identity.is_none())
    }

    pub(super) fn authenticate(&mut self, proof: &Proof, identity: Identity) -> Option<[u8; 32]> {
        if self.get(proof)?.identity.is_some() {
            return None;
        }
        self.0.remove(&proof.id);
        self.0.retain(|_, entry| entry.valid(Instant::now()));
        let operator_sessions = self.0.iter().filter(|(_, session)| {
            session
                .identity
                .as_ref()
                .is_some_and(|entry| entry.operator.id == identity.operator.id)
        });
        if operator_sessions.clone().count() >= MAX_OPERATOR_SESSIONS
            && let Some((&oldest, _)) = operator_sessions.min_by_key(|(_, session)| session.created)
        {
            self.0.remove(&oldest);
        }
        self.insert(&proof.peer, Some(identity)).map(|(id, _)| id)
    }

    pub(super) fn identity(&mut self, proof: &Proof) -> Option<(Identity, Zeroizing<[u8; 32]>)> {
        let session = self.get(proof)?;
        let identity = session.identity.as_ref()?.clone();
        session.used = Instant::now();
        Some((identity, session.csrf.clone()))
    }

    pub(super) fn forget(&mut self, proof: &Proof) {
        if self.get(proof).is_some() {
            self.0.remove(&proof.id);
        }
    }

    pub(super) fn set_notice(
        &mut self,
        proof: &Proof,
        page: Page,
        device: String,
        message: &'static str,
    ) {
        if let Some(session) = self.get(proof) {
            session.notice = Some((page, device, message));
        }
    }

    pub(super) fn notice(
        &mut self,
        proof: &Proof,
        page: Page,
        device: Option<&str>,
    ) -> Option<&'static str> {
        let session = self.get(proof)?;
        if session
            .notice
            .as_ref()
            .is_some_and(|(target_page, target, _)| {
                *target_page == page && Some(target.as_str()) == device
            })
        {
            session.notice.take().map(|(_, _, message)| message)
        } else {
            None
        }
    }

    pub(super) fn review(&mut self, proof: &Proof, action: Action) -> Option<[u8; 32]> {
        let session = self.get(proof)?;
        session.identity.as_ref()?;
        let now = Instant::now();
        session.pending.retain(|_, pending| now < pending.expiry);
        if session.pending.len() >= MAX_REVIEWS {
            return None;
        }
        let id = *secret()?;
        if session.pending.contains_key(&id) {
            return None;
        }
        session.pending.insert(
            id,
            Pending {
                expiry: now + REVIEW_WINDOW,
                action,
            },
        );
        Some(id)
    }

    pub(super) fn consume(&mut self, proof: &Proof, page: Page, id: &[u8; 32]) -> Option<Action> {
        let session = self.get(proof)?;
        let pending = session.pending.get(id)?;
        if pending.expiry <= Instant::now() || pending.action.page() != page {
            return None;
        }
        session.pending.remove(id).map(|pending| pending.action)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use radix_store::ConsoleRole;

    fn sign_in(sessions: &mut Sessions, peer: &Peer, operator: &str) -> Proof {
        let (id, _) = sessions.bootstrap(None, peer).unwrap();
        let start = Proof {
            id,
            peer: peer.clone(),
        };
        let id = sessions
            .authenticate(
                &start,
                Identity::legacy(
                    Zeroizing::new([0; 32]),
                    ConsoleOperator {
                        id: operator.to_owned(),
                        role: ConsoleRole::Viewer,
                    },
                ),
            )
            .unwrap();
        Proof {
            id,
            peer: peer.clone(),
        }
    }

    #[test]
    fn confirmed_sessions_are_limited_per_operator_across_origins() {
        let peer = Peer {
            fingerprint: Some([1; 32]),
            host: "radix.test".to_owned(),
            not_after: u64::MAX,
            remote: "::1".parse().unwrap(),
        };
        let mut second_origin = peer.clone();
        second_origin.host.push_str(":8443");
        let mut sessions = Sessions::default();
        let other = sign_in(&mut sessions, &peer, "other");
        let first = sign_in(&mut sessions, &peer, "viewer");
        for _ in 0..MAX_OPERATOR_SESSIONS {
            sign_in(&mut sessions, &second_origin, "viewer");
        }
        assert!(sessions.identity(&first).is_none());
        assert!(sessions.identity(&other).is_some());
        assert_eq!(sessions.0.len(), MAX_OPERATOR_SESSIONS + 1);
    }
}
