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
const MAX_PENDING_PER_PEER: usize = 8;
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LoginState {
    SignedIn,
    Pending,
    Expired,
}

pub(super) struct LoginForm {
    pub(super) new_id: Option<[u8; 32]>,
    pub(super) csrf: Zeroizing<[u8; 32]>,
    pub(super) remaining: Duration,
}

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

    // A page in another tab must not keep a signed-in operator active.
    pub(super) fn login_state(&mut self, proof: Option<&Proof>) -> LoginState {
        match proof.and_then(|proof| self.get(proof)) {
            Some(session) if session.identity.is_some() => LoginState::SignedIn,
            Some(_) => LoginState::Pending,
            None => LoginState::Expired,
        }
    }

    pub(super) fn bootstrap(&mut self, proof: Option<&Proof>, peer: &Peer) -> Option<LoginForm> {
        if let Some(proof) = proof
            && let Some(session) = self.get(proof)
        {
            // Never send a stale Set-Cookie from a concurrent background check.
            return session.identity.is_none().then(|| {
                // Track recent form use without moving the expiry deadline.
                session.used = Instant::now();
                LoginForm {
                    new_id: None,
                    csrf: session.csrf.clone(),
                    remaining: LOGIN_WINDOW.saturating_sub(session.created.elapsed()),
                }
            });
        }
        // Browsers behind the same gateway can share the pending-form limit.
        // Recycle only this peer's least recently used anonymous form.
        let now = Instant::now();
        let pending = self.0.iter().filter(|(_, entry)| {
            entry.identity.is_none() && entry.matches(peer) && entry.valid(now)
        });
        if pending.clone().count() >= MAX_PENDING_PER_PEER
            && let Some((&oldest, _)) = pending.min_by_key(|(_, entry)| entry.used)
        {
            self.0.remove(&oldest);
        }
        let (id, csrf) = self.insert(peer, None)?;
        Some(LoginForm {
            new_id: Some(id),
            csrf,
            remaining: LOGIN_WINDOW,
        })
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
                *target_page == page
                    && ((target.is_empty() && device.is_none()) || Some(target.as_str()) == device)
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
        let id = sessions.bootstrap(None, peer).unwrap().new_id.unwrap();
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
    fn pending_forms_share_a_limit_without_displacing_other_peers_or_operators() {
        let peer = Peer {
            fingerprint: None,
            host: "radix.test".to_owned(),
            not_after: u64::MAX,
            remote: "::1".parse().unwrap(),
        };
        let mut sessions = Sessions::default();
        let signed = sign_in(&mut sessions, &peer, "viewer");
        let other = Peer {
            remote: "127.0.0.1".parse().unwrap(),
            ..peer.clone()
        };
        let separate = Proof {
            id: sessions.bootstrap(None, &other).unwrap().new_id.unwrap(),
            peer: other,
        };
        let pages: Vec<_> = (0..MAX_PENDING_PER_PEER)
            .map(|_| Proof {
                id: sessions.bootstrap(None, &peer).unwrap().new_id.unwrap(),
                peer: peer.clone(),
            })
            .collect();
        sessions.0.get_mut(&pages[0].id).unwrap().used -= Duration::from_secs(20);
        sessions.0.get_mut(&pages[1].id).unwrap().used -= Duration::from_secs(10);
        sessions.bootstrap(Some(&pages[0]), &peer).unwrap();
        sessions.bootstrap(None, &peer).unwrap();
        assert_eq!(sessions.0.len(), MAX_PENDING_PER_PEER + 2);
        assert!(sessions.pending_login(&separate));
        assert!(sessions.pending_login(&pages[0]));
        assert!(!sessions.pending_login(&pages[1]));
        assert_eq!(sessions.login_state(Some(&signed)), LoginState::SignedIn);
    }

    #[test]
    fn login_checks_do_not_extend_either_session_lifetime() {
        let peer = Peer {
            fingerprint: None,
            host: "radix.test".to_owned(),
            not_after: u64::MAX,
            remote: "::1".parse().unwrap(),
        };
        let mut sessions = Sessions::default();
        let first = sessions.bootstrap(None, &peer).unwrap();
        let proof = Proof {
            id: first.new_id.unwrap(),
            peer: peer.clone(),
        };
        sessions.0.get_mut(&proof.id).unwrap().created -= Duration::from_secs(250);
        let reused = sessions.bootstrap(Some(&proof), &peer).unwrap();
        assert!(reused.new_id.is_none());
        assert_eq!(reused.csrf, first.csrf);
        assert!(reused.remaining <= Duration::from_secs(50));
        sessions.0.get_mut(&proof.id).unwrap().created -= Duration::from_secs(50);
        assert_eq!(sessions.login_state(Some(&proof)), LoginState::Expired);
        let fresh = sessions.bootstrap(Some(&proof), &peer).unwrap();
        assert_ne!(fresh.new_id, first.new_id);
        assert_ne!(fresh.csrf, first.csrf);
        assert!(!sessions.pending_login(&proof));

        let signed = sign_in(&mut sessions, &peer, "viewer");
        let used = sessions.0[&signed.id].used;
        assert_eq!(sessions.login_state(Some(&signed)), LoginState::SignedIn);
        assert_eq!(sessions.0[&signed.id].used, used);
        sessions.0.get_mut(&signed.id).unwrap().used -= IDLE_WINDOW;
        assert_eq!(sessions.login_state(Some(&signed)), LoginState::Expired);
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
