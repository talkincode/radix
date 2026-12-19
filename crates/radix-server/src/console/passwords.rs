//! Managed operator passwords and bounded CPU work.
use super::{Error, Result, hex, secret};
use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version,
    password_hash::SaltString,
};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

const MEMORY_KIB: u32 = 32 * 1024;
const ITERATIONS: u32 = 3;
const WINDOW: Duration = Duration::from_secs(60);
const MAX_LENGTH: usize = 128;

pub(crate) fn valid_password(value: &str, username: &str) -> bool {
    (15..=MAX_LENGTH).contains(&value.chars().count())
        && !value.chars().any(char::is_control)
        && value.chars().any(|character| !character.is_whitespace())
        && value
            .chars()
            .next()
            .is_some_and(|first| value.chars().any(|character| first != character))
        && !value.eq_ignore_ascii_case(username)
}

fn hasher() -> Argon2<'static> {
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(MEMORY_KIB, ITERATIONS, 1, Some(32)).expect("fixed Argon2id parameters"),
    )
}

pub(crate) fn hash_password(value: &str) -> std::result::Result<String, &'static str> {
    let random = secret().ok_or("password entropy unavailable")?;
    let salt = SaltString::encode_b64(&random[..16]).map_err(|_| "cannot encode password salt")?;
    hasher()
        .hash_password(value.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| "cannot hash operator password")
}

fn configured_hash(input: &str) -> Option<PasswordHash<'_>> {
    let hash = PasswordHash::new(input).ok()?;
    if hash.algorithm.as_str() != "argon2id"
        || hash.version != Some(19)
        || hash.params.get_decimal("m")? != MEMORY_KIB
        || hash.params.get_decimal("t")? != ITERATIONS
        || hash.params.get_decimal("p")? != 1
    {
        return None;
    }
    Some(hash)
}

struct Attempts {
    starts: u16,
    start: Instant,
    ips: HashMap<IpAddr, u16>,
    accounts: HashMap<String, u16>,
}

impl Attempts {
    fn new(now: Instant) -> Self {
        Self {
            starts: 0,
            start: now,
            ips: HashMap::new(),
            accounts: HashMap::new(),
        }
    }

    fn admit(&mut self, ip: IpAddr, username: &str, now: Instant) -> bool {
        if now.duration_since(self.start) >= WINDOW {
            *self = Self::new(now);
        }
        if self.starts >= 80
            || self.ips.get(&ip).copied().unwrap_or(0) >= 16
            || self.accounts.get(username).copied().unwrap_or(0) >= 8
        {
            return false;
        }
        self.starts += 1;
        *self.ips.entry(ip).or_default() += 1;
        *self.accounts.entry(username.to_owned()).or_default() += 1;
        true
    }
}

pub(super) struct Passwords {
    dummy: String,
    work: Arc<Semaphore>,
    attempts: Mutex<Attempts>,
}

impl Passwords {
    pub(super) fn new() -> std::result::Result<Self, &'static str> {
        let dummy = hex(&*secret().ok_or("password entropy unavailable")?);
        Ok(Self {
            dummy: hash_password(&dummy)?,
            work: Arc::new(Semaphore::new(2)),
            attempts: Mutex::new(Attempts::new(Instant::now())),
        })
    }

    pub(super) fn charge(&self, ip: IpAddr, username: &str) -> Result<()> {
        let mut attempts = self
            .attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if attempts.admit(ip, username, Instant::now()) {
            Ok(())
        } else {
            Err(Error::Limited)
        }
    }

    pub(super) async fn verify(
        &self,
        submitted: Zeroizing<String>,
        stored: Option<String>,
    ) -> Result<bool> {
        let dummy = self.dummy.clone();
        self.run(move || {
            let candidate = stored.as_deref().and_then(configured_hash);
            // Always verify one valid-cost hash for unknown and disabled accounts.
            let fallback = configured_hash(&dummy).expect("generated dummy password hash");
            let hash = candidate.as_ref().unwrap_or(&fallback);
            let reasonable = submitted.len() <= 4 * MAX_LENGTH;
            let verified = hasher()
                .verify_password(
                    if reasonable {
                        submitted.as_bytes()
                    } else {
                        b""
                    },
                    hash,
                )
                .is_ok();
            Ok(reasonable && verified && candidate.is_some())
        })
        .await
    }

    pub(super) async fn hash(&self, submitted: Zeroizing<String>) -> Result<String> {
        self.run(move || hash_password(&submitted).map_err(|_| Error::Storage))
            .await
    }

    async fn run<T: Send + 'static>(
        &self,
        task: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let permit = self
            .work
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Limited)?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            task()
        })
        .await
        .map_err(|_| Error::Storage)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiter_is_bounded_and_expires() {
        let now = Instant::now();
        let mut attempts = Attempts::new(now);
        for _ in 0..8 {
            assert!(attempts.admit("::1".parse().unwrap(), "operator", now));
        }
        assert!(!attempts.admit("127.0.0.1".parse().unwrap(), "operator", now));
        assert!(attempts.admit("127.0.0.1".parse().unwrap(), "other", now));
        assert!(attempts.admit("::1".parse().unwrap(), "operator", now + WINDOW));
    }

    #[test]
    fn password_policy_preserves_spaces_and_unicode() {
        assert!(valid_password(
            "足够长的一段密码，保留前后空格！ ",
            "operator"
        ));
        assert!(!valid_password("short phrase", "operator"));
        assert!(!valid_password("aaaaaaaaaaaaaaaa", "operator"));
    }
}
