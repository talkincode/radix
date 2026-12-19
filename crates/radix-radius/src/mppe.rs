//! RFC 2548 §2.4.2 and §2.4.3, for legacy RADIUS key transport only.
use md5::{Digest, Md5};

const RECV_KEY: u8 = 17;
const SEND_KEY: u8 = 16;

/// The first 32 MSK octets form the receive key, the next 32 the send key.
/// RFC 2548 requires high salt bits set and unique salts within a packet.
pub(crate) fn keys(
    secret: &[u8],
    authenticator: &[u8; 16],
    msk: &[u8; 64],
    salt: [u8; 4],
) -> ([u8; 56], [u8; 56]) {
    let recv_salt = [salt[0] | 0x80, salt[1]];
    let mut send_salt = [salt[2] | 0x80, salt[3]];
    if send_salt == recv_salt {
        send_salt[1] ^= 1;
    }
    let keys = msk.as_chunks::<32>().0;
    (
        wrap(RECV_KEY, secret, authenticator, recv_salt, &keys[0]),
        wrap(SEND_KEY, secret, authenticator, send_salt, &keys[1]),
    )
}

/// Each VSA value contains the Microsoft vendor ID, type, vendor length,
/// two-byte salt and three encrypted 16-byte blocks (length, key, padding).
fn wrap(
    kind: u8,
    secret: &[u8],
    authenticator: &[u8; 16],
    salt: [u8; 2],
    key: &[u8; 32],
) -> [u8; 56] {
    let mut value = [0; 56];
    value[..8].copy_from_slice(&[0, 0, 1, 55, kind, 52, salt[0], salt[1]]);
    value[8] = 32;
    value[9..41].copy_from_slice(key);
    let mut digest = Md5::new()
        .chain_update(secret)
        .chain_update(authenticator)
        .chain_update(salt);
    for block in value[8..].as_chunks_mut::<16>().0 {
        for (byte, mask) in block.iter_mut().zip(digest.finalize_reset()) {
            *byte ^= mask;
        }
        digest.update(secret);
        digest.update(block);
    }
    value
}
