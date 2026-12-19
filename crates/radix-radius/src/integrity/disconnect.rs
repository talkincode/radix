//! Receive-only verification of a paired RFC 5176 lab exchange. This is a
//! deliberately narrow wire profile, separate from normal listener traffic.
use super::{DropReason, authenticator, mac};
use crate::dictionary::{CLASS, MESSAGE_AUTHENTICATOR, PROXY_STATE};
use hmac::Mac;
use subtle::ConstantTimeEq;

/// Values expected from an independent observation and a fresh attempt ID.
/// The peer must separately check ownership. Class is an accounting value.
pub struct DisconnectEvidence<'a> {
    pub nas: &'a [u8],
    pub session: &'a [u8],
    pub class: &'a [u8],
    pub nonce: &'a [u8; 16],
}

/// These results describe only the reply. Neither proves loss of traffic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DisconnectReply {
    Ack,
    Nak,
}

impl DisconnectEvidence<'_> {
    /// Require an exact request and response with matching Proxy-State and
    /// Message-Authenticator on both legs. Reject all unsupported attributes,
    /// duplicates, padding and reordered fields in this fixed lab profile.
    pub fn verify(
        &self,
        secret: &[u8],
        request: &[u8],
        response: &[u8],
    ) -> Result<DisconnectReply, DropReason> {
        if secret.len() < 16 {
            return Err(DropReason::Integrity);
        }
        self.verify_pair(secret, request, response)
    }

    /// Check the wire format inside the lab's authenticated RadSec channel.
    /// The RFC 6614 value is public. A matching pair does not authenticate the
    /// sender or prove that TLS was used. Never use this method for UDP.
    pub fn verify_radsec(
        &self,
        request: &[u8],
        response: &[u8],
    ) -> Result<DisconnectReply, DropReason> {
        self.verify_pair(b"radsec", request, response)
    }

    fn verify_pair(
        &self,
        secret: &[u8],
        request: &[u8],
        response: &[u8],
    ) -> Result<DisconnectReply, DropReason> {
        let reply = match response.first() {
            Some(41) => DisconnectReply::Ack,
            Some(42) => DisconnectReply::Nak,
            _ => return Err(DropReason::Framing),
        };
        if request.first() != Some(&40) {
            return Err(DropReason::Framing);
        }
        let proxy = (PROXY_STATE, self.nonce.as_slice());
        let expected = [
            (32, self.nas),
            (44, self.session),
            (CLASS, self.class),
            proxy,
        ];
        let original = verify_leg(request, secret, self.nonce[0], &[0; 16], &expected)?;
        verify_leg(response, secret, self.nonce[0], &original, &[proxy])?;
        Ok(reply)
    }
}

fn verify_leg(
    wire: &[u8],
    secret: &[u8],
    id: u8,
    original: &[u8; 16],
    expected: &[(u8, &[u8])],
) -> Result<[u8; 16], DropReason> {
    if !(38..=4096).contains(&wire.len())
        || wire[1] != id
        || usize::from(u16::from_be_bytes([wire[2], wire[3]])) != wire.len()
    {
        return Err(DropReason::Framing);
    }
    let mut rest = &wire[20..];
    for &(kind, value) in expected {
        if !(1..=253).contains(&value.len()) {
            return Err(DropReason::Attributes);
        }
        rest = rest
            .strip_prefix(&[kind, (value.len() + 2) as u8])
            .and_then(|r| r.strip_prefix(value))
            .ok_or(DropReason::Attributes)?;
    }
    if rest.len() != 18 || !rest.starts_with(&[MESSAGE_AUTHENTICATOR, 18]) {
        return Err(DropReason::Attributes);
    }
    // RFC 5176 sections 2.3 and 3.4. Both checks use zeroes for the
    // request, and the verified request authenticator for the response.
    let mut bytes = wire.to_vec();
    bytes[4..20].copy_from_slice(original);
    let tag = authenticator(&bytes, secret);
    if !bool::from(tag.as_slice().ct_eq(&wire[4..20])) {
        return Err(DropReason::Integrity);
    }
    bytes[wire.len() - 16..].fill(0);
    mac(&bytes, secret)
        .verify_slice(&rest[2..])
        .map_err(|_| DropReason::Integrity)?;
    Ok(tag)
}
