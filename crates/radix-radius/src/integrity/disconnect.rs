//! RFC 5176 Disconnect datagrams and verification. Normal listeners do not
//! accept these codes.
use super::{DropReason, authenticator, mac};
use crate::{
    HEADER,
    dictionary::{CLASS, MESSAGE_AUTHENTICATOR, PROXY_STATE},
};
use hmac::Mac;
use std::{
    num::NonZeroU32,
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;

const REQUEST: u8 = 40;
const ACK: u8 = 41;
const NAK: u8 = 42;
const USER_NAME: u8 = 1;
const NAS_PORT: u8 = 5;
const CALLING_STATION_ID: u8 = 31;
const NAS_IDENTIFIER: u8 = 32;
const ACCT_SESSION_ID: u8 = 44;
const ACCT_TERMINATE_CAUSE: u8 = 49;
const EVENT_TIMESTAMP: u8 = 55;
const NAS_PORT_ID: u8 = 87;
const ERROR_CAUSE: u8 = 101;
const MAX_PACKET: usize = 4096;

/// A signed request for exactly one NAS session. The caller must establish
/// ownership independently and send to the registered NAS over a connected
/// socket. The NAS identifier is the identity sent by that NAS in RADIUS.
pub struct DisconnectRequest {
    wire: Vec<u8>,
    proxy_state: Option<[u8; 16]>,
}

/// Additional exact selectors from authenticated accounting for the same
/// live session. They supplement the NAS-Identifier and Acct-Session-Id.
pub struct DisconnectSelectors<'a> {
    pub nas_port: NonZeroU32,
    pub nas_port_id: &'a str,
    pub calling_station_id: &'a str,
    pub user_name: &'a str,
}

impl DisconnectRequest {
    /// Build a request with the NAS identity and exact Acct-Session-Id as
    /// selectors. Use a fresh identifier and independently random Proxy-State
    /// for a new exchange. The shared secret must contain at least 16 bytes.
    pub fn new(
        secret: &[u8],
        identifier: u8,
        nas_identifier: &[u8],
        acct_session_id: &[u8],
        proxy_state: Option<[u8; 16]>,
    ) -> Result<Self, DropReason> {
        if secret.len() < 16 {
            return Err(DropReason::Integrity);
        }
        Self::encode(
            secret,
            identifier,
            nas_identifier,
            acct_session_id,
            proxy_state,
            None,
        )
    }

    /// Build a request that also includes the observed port, client and user
    /// selectors. The text values must be printable ASCII.
    pub fn with_selectors(
        secret: &[u8],
        identifier: u8,
        nas_identifier: &[u8],
        acct_session_id: &[u8],
        proxy_state: Option<[u8; 16]>,
        selectors: DisconnectSelectors<'_>,
    ) -> Result<Self, DropReason> {
        if secret.len() < 16 {
            return Err(DropReason::Integrity);
        }
        Self::encode(
            secret,
            identifier,
            nas_identifier,
            acct_session_id,
            proxy_state,
            Some(selectors),
        )
    }

    /// Build a Disconnect for an independently authenticated RadSec stream.
    /// The public RFC 6614 wire value does not authenticate the peer.
    pub fn new_radsec(
        identifier: u8,
        nas_identifier: &[u8],
        acct_session_id: &[u8],
        proxy_state: [u8; 16],
        selectors: Option<DisconnectSelectors<'_>>,
    ) -> Result<Self, DropReason> {
        Self::encode(
            b"radsec",
            identifier,
            nas_identifier,
            acct_session_id,
            Some(proxy_state),
            selectors,
        )
    }

    fn encode(
        secret: &[u8],
        identifier: u8,
        nas_identifier: &[u8],
        acct_session_id: &[u8],
        proxy_state: Option<[u8; 16]>,
        selectors: Option<DisconnectSelectors<'_>>,
    ) -> Result<Self, DropReason> {
        if [nas_identifier, acct_session_id]
            .iter()
            .any(|value| !(1..=253).contains(&value.len()))
        {
            return Err(DropReason::Attributes);
        }
        let mut wire = vec![0; HEADER];
        wire[0] = REQUEST;
        wire[1] = identifier;
        append(&mut wire, NAS_IDENTIFIER, nas_identifier);
        append(&mut wire, ACCT_SESSION_ID, acct_session_id);
        if let Some(selectors) = selectors {
            append(&mut wire, NAS_PORT, &selectors.nas_port.get().to_be_bytes());
            for (kind, value) in [
                (NAS_PORT_ID, selectors.nas_port_id),
                (CALLING_STATION_ID, selectors.calling_station_id),
                (USER_NAME, selectors.user_name),
            ] {
                if !(1..=253).contains(&value.len())
                    || !value.bytes().all(|byte| (b' '..=b'~').contains(&byte))
                {
                    return Err(DropReason::Attributes);
                }
                append(&mut wire, kind, value.as_bytes());
            }
        }
        if let Some(state) = &proxy_state {
            append(&mut wire, PROXY_STATE, state);
        }
        append(&mut wire, MESSAGE_AUTHENTICATOR, &[0; 16]);
        let len = wire.len();
        wire[2..4].copy_from_slice(&(len as u16).to_be_bytes());

        // RFC 5176 §3.4. Compute the MAC with a zeroed authenticator and
        // insert it before computing the request authenticator.
        let tag = mac(&wire, secret).finalize().into_bytes();
        wire[len - 16..].copy_from_slice(&tag);
        let tag = authenticator(&wire, secret);
        wire[4..HEADER].copy_from_slice(&tag);
        Ok(Self { wire, proxy_state })
    }

    /// Return the serialized request for transmission. Treat it as private.
    pub fn as_bytes(&self) -> &[u8] {
        &self.wire
    }

    /// Verify a reply from the connected NAS. Require both authenticators
    /// and the exact Proxy-State echo when the request included one.
    pub fn verify_reply(
        &self,
        secret: &[u8],
        response: &[u8],
    ) -> Result<DisconnectReply, DropReason> {
        if secret.len() < 16 {
            return Err(DropReason::Integrity);
        }
        self.verify_reply_with_secret(secret, response)
    }

    /// Verify the reply on the same independently authenticated RadSec stream.
    pub fn verify_radsec_reply(&self, response: &[u8]) -> Result<DisconnectReply, DropReason> {
        self.verify_reply_with_secret(b"radsec", response)
    }

    fn verify_reply_with_secret(
        &self,
        secret: &[u8],
        response: &[u8],
    ) -> Result<DisconnectReply, DropReason> {
        if !(HEADER..=MAX_PACKET).contains(&response.len())
            || response[1] != self.wire[1]
            || usize::from(u16::from_be_bytes([response[2], response[3]])) != response.len()
        {
            return Err(DropReason::Framing);
        }
        let reply = match response[0] {
            ACK => DisconnectReply::Ack,
            NAK => DisconnectReply::Nak,
            _ => return Err(DropReason::Framing),
        };
        let mut wire = response.to_vec();
        wire[4..HEADER].copy_from_slice(&self.wire[4..HEADER]);
        if !bool::from(authenticator(&wire, secret).ct_eq(&response[4..HEADER])) {
            return Err(DropReason::Integrity);
        }

        let nas_end = HEADER + usize::from(self.wire[HEADER + 1]);
        let nas_identifier = &self.wire[HEADER + 2..nas_end];
        let mut offset = HEADER;
        let mut message_authenticator = None;
        let mut echoed_state = None;
        let mut reported_nas = false;
        let mut timestamp = None;
        let mut terminate_cause = false;
        let mut residual_context_removed = false;
        while offset < response.len() {
            let header = response
                .get(offset..offset + 2)
                .ok_or(DropReason::Attributes)?;
            let end = offset + usize::from(header[1]);
            let value = response
                .get(offset + 2..end)
                .filter(|value| !value.is_empty())
                .ok_or(DropReason::Attributes)?;
            match header[0] {
                MESSAGE_AUTHENTICATOR if value.len() == 16 && message_authenticator.is_none() => {
                    message_authenticator = Some(value);
                    wire[offset + 2..end].fill(0);
                }
                PROXY_STATE if echoed_state.is_none() => echoed_state = Some(value),
                // Some RouterOS versions include their identity in a NAK.
                // Bind it to the identity already supplied in the request.
                NAS_IDENTIFIER
                    if reply == DisconnectReply::Nak
                        && !reported_nas
                        && value == nas_identifier =>
                {
                    reported_nas = true;
                }
                EVENT_TIMESTAMP if timestamp.is_none() && value.len() == 4 => {
                    timestamp = Some(u32::from_be_bytes(
                        value.try_into().map_err(|_| DropReason::Attributes)?,
                    ));
                }
                ACCT_TERMINATE_CAUSE
                    if reply == DisconnectReply::Ack && value.len() == 4 && !terminate_cause =>
                {
                    terminate_cause = true;
                }
                ERROR_CAUSE if reply == DisconnectReply::Nak && value.len() == 4 => (),
                // RFC 5176 §3.5 defines code 201 for a Disconnect-ACK
                // that only removed residual context.
                ERROR_CAUSE
                    if reply == DisconnectReply::Ack
                        && value == 201u32.to_be_bytes()
                        && !residual_context_removed =>
                {
                    residual_context_removed = true;
                }
                _ => return Err(DropReason::Attributes),
            }
            offset = end;
        }

        if echoed_state != self.proxy_state.as_ref().map(<[u8; 16]>::as_slice) {
            return Err(DropReason::Attributes);
        }
        let tag = message_authenticator.ok_or(DropReason::Integrity)?;
        mac(&wire, secret)
            .verify_slice(tag)
            .map_err(|_| DropReason::Integrity)?;
        if let Some(time) = timestamp {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| DropReason::Integrity)?;
            // RFC 5176 §6.3 suggests a default window of 300 seconds.
            if now.as_secs().abs_diff(u64::from(time)) > 300 {
                return Err(DropReason::Integrity);
            }
        }
        Ok(reply)
    }
}

fn append(wire: &mut Vec<u8>, kind: u8, value: &[u8]) {
    wire.extend_from_slice(&[kind, (value.len() + 2) as u8]);
    wire.extend_from_slice(value);
}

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
            Some(&ACK) => DisconnectReply::Ack,
            Some(&NAK) => DisconnectReply::Nak,
            _ => return Err(DropReason::Framing),
        };
        if request.first() != Some(&REQUEST) {
            return Err(DropReason::Framing);
        }
        let proxy = (PROXY_STATE, self.nonce.as_slice());
        let expected = [
            (NAS_IDENTIFIER, self.nas),
            (ACCT_SESSION_ID, self.session),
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
    if !(38..=MAX_PACKET).contains(&wire.len())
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

#[cfg(test)]
mod tests {
    use super::*;

    // Independent Python hashlib/hmac vectors for RFC 5176 §§2.3 and 3.4.
    const SECRET: &[u8] = b"radix-disconnect-fixture";
    const NONCE: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    #[test]
    fn signed_live_request_and_both_replies() {
        let hex = |value: &str| -> Vec<u8> {
            (0..value.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
                .collect()
        };
        let request =
            DisconnectRequest::new(SECRET, 73, b"wired-lab", b"00000001", Some(NONCE)).unwrap();
        assert!(
            request.as_bytes()
                == hex(concat!(
                    "2849004df5d6cb5791ad1c33e4a39c1e87d59c7c200b77697265642d6c6162",
                    "2c0a30303030303030312112000102030405060708090a0b0c0d0e0f",
                    "50127c8af034183aa81d1a5d15ec75569eff"
                ))
        );
        for (outcome, encoded) in [
            (
                DisconnectReply::Ack,
                concat!(
                    "2949003ec42ae94e93bebfd4b1da8ea0854d9552310600000006",
                    "2112000102030405060708090a0b0c0d0e0f5012b0e5d202cd09d3b2d3e4c8b14a24ecb8"
                ),
            ),
            (
                DisconnectReply::Nak,
                concat!(
                    "2a490049cc0ee9f5ead6cb87e1a93408452f9c5b200b77697265642d6c6162",
                    "2112000102030405060708090a0b0c0d0e0f6506000001f7501253d58094b2148eabfdbb5e360cec6ac9"
                ),
            ),
            (
                DisconnectReply::Ack,
                concat!(
                    "2949003e9f7244c335a680c3a293103c42abeca62112000102030405060708090a0b0c0d0e0f",
                    "6506000000c950121429e31f29af991e39a397073bdbf7d3"
                ),
            ),
        ] {
            let mut reply = hex(encoded);
            assert_eq!(request.verify_reply(SECRET, &reply), Ok(outcome));
            reply.push(0);
            assert_eq!(
                request.verify_reply(SECRET, &reply),
                Err(DropReason::Framing)
            );
            reply.pop();
            reply[4] ^= 1;
            assert_eq!(
                request.verify_reply(SECRET, &reply),
                Err(DropReason::Integrity)
            );
        }
        let wrong_nas = hex(concat!(
            "2a490049c928693dd94cd8f77f124e6cb5fdfa56200b756e72656c61746564",
            "2112000102030405060708090a0b0c0d0e0f6506000001f7501271a7cde4c70c5ce0eee15c0beea22489"
        ));
        assert_eq!(
            request.verify_reply(SECRET, &wrong_nas),
            Err(DropReason::Attributes)
        );
    }
}
