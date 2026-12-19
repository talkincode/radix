//! Match a transient NAS observation to its stored accounting token.
use hmac::{Hmac, Mac};
use sha2::Sha256;

/// The same NAS key applies across transports. Never persist the raw session ID.
pub(crate) fn token(key: &[u8], nas: &str, session: &[u8]) -> [u8; 32] {
    let mut tag = Hmac::<Sha256>::new_from_slice(key).expect("valid HMAC key");
    tag.update(b"radix/session/v1\0");
    tag.update(nas.as_bytes());
    tag.update(&[0]);
    tag.update(session);
    tag.finalize().into_bytes().into()
}
