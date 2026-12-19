//! WebAuthn ceremonies for local browser operators.
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Sha256;
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
pub(super) use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential};
use webauthn_rs::{
    fake::{FakePasskeyDistribution, WebauthnFakeCredentialGenerator},
    prelude::{
        Passkey, PasskeyAuthentication, PasskeyRegistration, Url, Uuid, Webauthn, WebauthnBuilder,
    },
};

const TTL: Duration = Duration::from_secs(5 * 60);
const MAX_PENDING: usize = 512;
const MAX_PENDING_PER_ACCOUNT: usize = 8;
const MAX_CREDENTIALS: usize = 16;
const MAX_CREDENTIAL_ID: usize = 1023;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Error {
    Configuration,
    Invalid,
    Limited,
    Rejected,
    Unavailable,
}

pub(super) struct Binding {
    pub(super) session: [u8; 32],
    pub(super) origin: String,
}

impl Binding {
    fn matches(&self, other: &Self) -> bool {
        self.origin == other.origin && bool::from(self.session.ct_eq(&other.session))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Account {
    pub(super) id: String,
    pub(super) revision: i64,
    pub(super) handle: [u8; 16],
}

pub(super) struct Registration {
    pub(super) account: Account,
    pub(super) label: String,
    pub(super) credential_id: Vec<u8>,
    pub(super) public_key: String,
}

/// The write transaction compares the original credential and the account revision
/// before persisting changes. Another assertion may have updated the record
/// after this challenge began.
pub(super) struct Assertion {
    pub(super) account: Account,
    pub(super) credential_id: Vec<u8>,
    pub(super) original_public_key: String,
    pub(super) updated_public_key: String,
}

enum Ceremony {
    Register {
        account: Account,
        label: String,
        state: PasskeyRegistration,
    },
    Authenticate {
        account: Account,
        state: PasskeyAuthentication,
        credentials: Vec<(Passkey, String)>,
    },
}

impl Ceremony {
    fn account(&self) -> &Account {
        match self {
            Self::Register { account, .. } | Self::Authenticate { account, .. } => account,
        }
    }

    fn registration(&self) -> bool {
        matches!(self, Self::Register { .. })
    }
}

struct Pending {
    binding: Binding,
    expires: Instant,
    ceremony: Ceremony,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientContext {
    #[serde(default)]
    cross_origin: bool,
}

pub(super) struct Passkeys {
    webauthn: Webauthn,
    origin: String,
    decoy_seed: [u8; 32],
    pending: Mutex<HashMap<String, Pending>>,
}

impl Passkeys {
    pub(super) fn new(rp_id: &str, origin: &str) -> Result<Self, Error> {
        let url = Url::parse(origin).map_err(|_| Error::Configuration)?;
        if url.scheme() != "https"
            || url.domain() != Some(rp_id)
            || url.origin().ascii_serialization() != origin
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(Error::Configuration);
        }

        let webauthn = WebauthnBuilder::new(rp_id, &url)
            .map_err(|_| Error::Configuration)?
            .rp_name("Radix")
            .timeout(TTL)
            .build()
            .map_err(|_| Error::Configuration)?;
        let decoy_seed = random()?;
        Ok(Self {
            webauthn,
            origin: origin.to_owned(),
            decoy_seed,
            pending: Mutex::default(),
        })
    }

    pub(super) fn start_registration(
        &self,
        binding: Binding,
        account: Account,
        username: &str,
        label: &str,
        existing: &[Vec<u8>],
    ) -> Result<Value, Error> {
        let label = label.trim();
        if label.is_empty() || label.chars().count() > 64 || label.chars().any(char::is_control) {
            return Err(Error::Invalid);
        }
        if existing.len() >= MAX_CREDENTIALS {
            return Err(Error::Limited);
        }
        let (options, state) = self
            .webauthn
            .start_passkey_registration(
                Uuid::from_bytes(account.handle),
                username,
                username,
                Some(existing.to_owned()),
            )
            .map_err(|_| Error::Unavailable)?;
        let id = challenge_id()?;
        self.insert(
            id.clone(),
            binding,
            Ceremony::Register {
                account,
                label: label.to_owned(),
                state,
            },
        )?;
        Ok(json!({ "challenge_id": id, "publicKey": options.public_key }))
    }

    pub(super) fn finish_registration(
        &self,
        binding: &Binding,
        id: &str,
        credential: RegisterPublicKeyCredential,
    ) -> Result<Registration, Error> {
        let Ceremony::Register {
            account,
            label,
            state,
        } = self.take(binding, id, true)?
        else {
            return Err(Error::Rejected);
        };
        check_context(&credential.response.client_data_json)?;
        let stored = self
            .webauthn
            .finish_passkey_registration(&credential, &state)
            .map_err(|_| Error::Rejected)?;
        let credential_id = stored.cred_id().clone();
        if credential_id.is_empty() || credential_id.len() > MAX_CREDENTIAL_ID {
            return Err(Error::Rejected);
        }
        let public_key = serde_json::to_string(&stored).map_err(|_| Error::Unavailable)?;
        Ok(Registration {
            account,
            label,
            credential_id,
            public_key,
        })
    }

    pub(super) fn start_authentication(
        &self,
        binding: Binding,
        username: &str,
        account: Option<Account>,
        passkeys: &[String],
    ) -> Result<Value, Error> {
        if binding.origin != self.origin {
            return Err(Error::Rejected);
        }
        if passkeys.len() > MAX_CREDENTIALS {
            return Err(Error::Limited);
        }
        let keys = passkeys
            .iter()
            .map(|key| serde_json::from_str::<Passkey>(key).map_err(|_| Error::Unavailable))
            .collect::<Result<Vec<_>, _>>()?;
        let (mut options, state) = self
            .webauthn
            .start_passkey_authentication(&keys)
            .map_err(|_| Error::Unavailable)?;

        // The caller cannot distinguish absent accounts from accounts with credentials
        // via the response status or the existence of an allow list.
        if account.is_none() || keys.is_empty() {
            let generator =
                WebauthnFakeCredentialGenerator::<FakePasskeyDistribution>::new(&self.decoy_seed)
                    .map_err(|_| Error::Unavailable)?;
            let mut ids = generator
                .generate(username.as_bytes())
                .map_err(|_| Error::Unavailable)?;
            if ids.is_empty() {
                let mut mac = Hmac::<Sha256>::new_from_slice(&self.decoy_seed)
                    .map_err(|_| Error::Unavailable)?;
                mac.update(username.as_bytes());
                ids.push(mac.finalize().into_bytes().to_vec());
            }
            let mut public_key =
                serde_json::to_value(options.public_key).map_err(|_| Error::Unavailable)?;
            public_key["allowCredentials"] = Value::Array(
                ids.iter()
                    .map(|id| json!({ "type": "public-key", "id": URL_SAFE_NO_PAD.encode(id) }))
                    .collect(),
            );
            // Decoy requests have no valid account/credential to verify. Do not
            // retain their states or let them compete with real ceremonies.
            return Ok(json!({ "challenge_id": challenge_id()?, "publicKey": public_key }));
        }

        // An authenticator's transport hints can disclose device types prior to
        // sign-in. The browser can use all supported transports without these.
        for credential in &mut options.public_key.allow_credentials {
            credential.transports = None;
        }
        let id = challenge_id()?;
        self.insert(
            id.clone(),
            binding,
            Ceremony::Authenticate {
                account: account.ok_or(Error::Rejected)?,
                state,
                credentials: keys.into_iter().zip(passkeys.iter().cloned()).collect(),
            },
        )?;
        Ok(json!({ "challenge_id": id, "publicKey": options.public_key }))
    }

    pub(super) fn finish_authentication(
        &self,
        binding: &Binding,
        id: &str,
        credential: PublicKeyCredential,
    ) -> Result<Assertion, Error> {
        let Ceremony::Authenticate {
            account,
            state,
            credentials,
        } = self.take(binding, id, false)?
        else {
            return Err(Error::Rejected);
        };
        check_context(&credential.response.client_data_json)?;
        if credential
            .get_user_unique_id()
            .is_some_and(|handle| handle != account.handle)
        {
            return Err(Error::Rejected);
        }

        let verified = self
            .webauthn
            .finish_passkey_authentication(&credential, &state)
            .map_err(|_| Error::Rejected)?;
        if !verified.user_verified() {
            return Err(Error::Rejected);
        }
        let credential_id = verified.cred_id().clone();
        let (mut key, original_public_key) = credentials
            .into_iter()
            .find(|(key, _)| key.cred_id() == &credential_id)
            .ok_or(Error::Rejected)?;
        let changed = key.update_credential(&verified).ok_or(Error::Rejected)?;
        let updated_public_key = if changed {
            serde_json::to_string(&key).map_err(|_| Error::Unavailable)?
        } else {
            original_public_key.clone()
        };
        Ok(Assertion {
            account,
            credential_id,
            original_public_key,
            updated_public_key,
        })
    }

    fn insert(&self, id: String, binding: Binding, ceremony: Ceremony) -> Result<(), Error> {
        if binding.origin != self.origin {
            return Err(Error::Rejected);
        }
        let now = Instant::now();
        let mut pending = self.pending.lock().map_err(|_| Error::Unavailable)?;
        let registration = ceremony.registration();
        pending.retain(|_, entry| {
            entry.expires > now
                && !(entry.ceremony.registration() == registration
                    && entry.binding.matches(&binding))
        });
        let mut previous = pending
            .iter()
            .filter(|(_, entry)| {
                entry.ceremony.registration() == registration
                    && entry.ceremony.account().id == ceremony.account().id
            })
            .collect::<Vec<_>>();
        if previous.len() >= MAX_PENDING_PER_ACCOUNT {
            previous.sort_unstable_by_key(|(_, entry)| entry.expires);
            let oldest = previous[0].0.clone();
            pending.remove(&oldest);
        }
        if pending.len() >= MAX_PENDING || pending.contains_key(&id) {
            return Err(Error::Limited);
        }
        pending.insert(
            id,
            Pending {
                binding,
                ceremony,
                expires: now + TTL,
            },
        );
        Ok(())
    }

    fn take(&self, binding: &Binding, id: &str, registration: bool) -> Result<Ceremony, Error> {
        if binding.origin != self.origin || id.len() != 64 {
            return Err(Error::Rejected);
        }
        let mut pending = self.pending.lock().map_err(|_| Error::Unavailable)?;
        if !pending.get(id).is_some_and(|entry| {
            entry.binding.matches(binding) && entry.ceremony.registration() == registration
        }) {
            return Err(Error::Rejected);
        }
        pending
            .remove(id)
            .filter(|entry| entry.expires > Instant::now())
            .map(|entry| entry.ceremony)
            .ok_or(Error::Rejected)
    }
}

fn check_context(client_data: &[u8]) -> Result<(), Error> {
    let context =
        serde_json::from_slice::<ClientContext>(client_data).map_err(|_| Error::Rejected)?;
    if context.cross_origin {
        return Err(Error::Rejected);
    }
    Ok(())
}

fn random() -> Result<[u8; 32], Error> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| Error::Unavailable)?;
    Ok(bytes)
}

fn challenge_id() -> Result<String, Error> {
    let bytes = random()?;
    let mut id = String::with_capacity(64);
    use std::fmt::Write as _;
    for byte in bytes {
        write!(id, "{byte:02x}").map_err(|_| Error::Unavailable)?;
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passkeys() -> Passkeys {
        Passkeys::new("localhost", "https://localhost:8443").unwrap()
    }

    fn binding(marker: u8) -> Binding {
        Binding {
            session: [marker; 32],
            origin: "https://localhost:8443".to_owned(),
        }
    }

    fn account() -> Account {
        Account {
            id: "test-operator".into(),
            revision: 2,
            handle: [3; 16],
        }
    }

    #[test]
    fn relying_party_requires_exact_canonical_https_origin() {
        passkeys();
        assert!(Passkeys::new("radix.example", "https://radix.example").is_ok());
        for (rp, origin) in [
            ("example", "https://radix.example"),
            ("radix.example", "https://other.example"),
            ("localhost", "http://localhost:8443"),
            ("localhost", "https://localhost:8443/console"),
            ("localhost", "https://localhost:8443?state=1"),
            ("localhost", "https://localhost:443"),
            ("localhost", "https://operator@localhost"),
            ("127.0.0.1", "https://127.0.0.1"),
        ] {
            assert!(
                matches!(Passkeys::new(rp, origin), Err(Error::Configuration)),
                "{rp} {origin}"
            );
        }
    }

    #[test]
    fn registration_is_single_use_and_bound_to_browser_session_and_purpose() {
        let passkeys = passkeys();
        let options = passkeys
            .start_registration(binding(1), account(), "operator", "My key", &[])
            .unwrap();
        assert_eq!(
            options["publicKey"]["authenticatorSelection"]["userVerification"],
            "required"
        );
        let id = options["challenge_id"].as_str().unwrap();
        assert!(matches!(
            passkeys.take(&binding(2), id, true),
            Err(Error::Rejected)
        ));
        assert!(matches!(
            passkeys.take(&binding(1), id, false),
            Err(Error::Rejected)
        ));
        assert!(matches!(
            passkeys.take(&binding(1), id, true),
            Ok(Ceremony::Register { .. })
        ));
        assert!(matches!(
            passkeys.take(&binding(1), id, true),
            Err(Error::Rejected)
        ));
    }

    #[test]
    fn abandoned_challenges_can_be_replaced_and_expired_challenges_are_rejected() {
        let passkeys = passkeys();
        let previous = passkeys
            .start_registration(binding(1), account(), "operator", "My first key", &[])
            .unwrap();
        let next = passkeys
            .start_registration(binding(1), account(), "operator", "My second key", &[])
            .unwrap();
        assert!(matches!(
            passkeys.take(
                &binding(1),
                previous["challenge_id"].as_str().unwrap(),
                true
            ),
            Err(Error::Rejected)
        ));
        let id = next["challenge_id"].as_str().unwrap();
        passkeys
            .pending
            .lock()
            .unwrap()
            .get_mut(id)
            .unwrap()
            .expires = Instant::now();
        assert!(matches!(
            passkeys.take(&binding(1), id, true),
            Err(Error::Rejected)
        ));
    }

    #[test]
    fn absent_passkeys_receive_stable_decoy_credentials_and_fresh_challenges() {
        let passkeys = passkeys();
        let absent = passkeys
            .start_authentication(binding(1), "operator", None, &[])
            .unwrap();
        let empty = passkeys
            .start_authentication(binding(1), "operator", Some(account()), &[])
            .unwrap();
        assert_ne!(absent["challenge_id"], empty["challenge_id"]);
        assert_ne!(
            absent["publicKey"]["challenge"],
            empty["publicKey"]["challenge"]
        );
        let list = absent["publicKey"]["allowCredentials"].as_array().unwrap();
        assert!(!list.is_empty());
        assert_eq!(
            absent["publicKey"]["allowCredentials"],
            empty["publicKey"]["allowCredentials"]
        );
        assert_eq!(absent["publicKey"]["userVerification"], "required");
        assert!(passkeys.pending.lock().unwrap().is_empty());
    }
}
