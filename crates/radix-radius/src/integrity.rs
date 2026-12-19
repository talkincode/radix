use crate::{
    Attribute, Code, Packet,
    dictionary::{self, EAP_MESSAGE, Field, MESSAGE_AUTHENTICATOR, PROXY_STATE},
};
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    Framing,
    WrongPort,
    Integrity,
    Attributes,
    TooLarge,
}

pub struct Response<'a> {
    pub wire: Vec<u8>,
    pub status: Option<u32>,
    pub session_id: Option<&'a [u8]>,
    pub framed_count: usize,
    pub eap: bool,
}

// Legacy RADIUS wire format only, RFC 2865 §3, 2866 §3 and 3579 §3.2.
fn authenticator(wire: &[u8], secret: &[u8]) -> [u8; 16] {
    Md5::new()
        .chain_update(wire)
        .chain_update(secret)
        .finalize()
        .into()
}

fn mac(wire: &[u8], secret: &[u8]) -> Hmac<Md5> {
    let mut h = Hmac::<Md5>::new_from_slice(secret).expect("HMAC accepts all key lengths");
    h.update(wire);
    h
}

fn verify(packet: &Packet<'_>, bytes: &[u8], secret: &[u8]) -> Result<(), DropReason> {
    let mut wire = bytes.to_vec();
    if packet.code == Code::AccountingRequest {
        wire[4..20].fill(0);
        if !bool::from(authenticator(&wire, secret).ct_eq(&packet.authenticator)) {
            return Err(DropReason::Integrity);
        }
    }
    let mut offset = 20;
    let mut found = None;
    for a in &packet.attributes {
        offset += 2;
        if a.kind == MESSAGE_AUTHENTICATOR {
            if found.is_some() || a.value.len() != 16 {
                return Err(DropReason::Integrity);
            }
            found = Some(a.value);
            wire[offset..offset + 16].fill(0);
        }
        offset += a.value.len();
    }
    match found {
        Some(tag) => mac(&wire, secret)
            .verify_slice(tag)
            .map_err(|_| DropReason::Integrity),
        None if packet.code == Code::AccountingRequest => Ok(()),
        None => Err(DropReason::Integrity),
    }
}

/// Only verified requests can produce a reply. The caller MUST persist the
/// accounting observation before transmitting an Accounting-Response.
pub fn process<'a>(
    bytes: &'a [u8],
    expected: Code,
    secret: &[u8],
) -> Result<Response<'a>, DropReason> {
    use DropReason::*;
    let packet = Packet::decode(bytes).map_err(|_| Framing)?;
    let acct = expected == Code::AccountingRequest;
    if packet.code != expected || (!acct && expected != Code::AccessRequest) {
        return Err(WrongPort);
    }
    if secret.is_empty() {
        return Err(Integrity);
    }
    let len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    verify(&packet, &bytes[..len], secret)?;

    let mut attrs = vec![];
    if !acct {
        attrs.push(Attribute {
            kind: MESSAGE_AUTHENTICATOR,
            value: &[0; 16],
        });
    }
    let mut status = None;
    let mut session_id = None;
    let mut nas = false;
    let mut framed_count = 0;
    let mut eap = vec![];
    let mut chunks = 0;
    let mut last_eap = false;
    let mut password = false;
    for &a in &packet.attributes {
        for f in dictionary::parse(a).ok_or(Attributes)? {
            match f {
                Field::NasAddress(_) | Field::NasIdentifier(_) => nas = true,
                Field::FramedAddress(_) | Field::FramedPrefix(..) => framed_count += 1,
                Field::ProxyState(v) => attrs.push(Attribute {
                    kind: PROXY_STATE,
                    value: v,
                }),
                Field::AcctStatus(n) => {
                    if !acct || status.replace(n).is_some() || !matches!(n, 1..=3 | 7 | 8) {
                        return Err(Attributes);
                    }
                }
                Field::SessionId(s) => {
                    if session_id.replace(s).is_some() {
                        return Err(Attributes);
                    }
                }
                Field::Password => {
                    if acct || password {
                        return Err(Attributes);
                    }
                    password = true;
                }
                Field::Eap(v) => {
                    if acct || (chunks > 0 && (!last_eap || v.is_empty() || eap.is_empty())) {
                        return Err(Attributes);
                    }
                    chunks += 1;
                    eap.extend_from_slice(v);
                }
                _ => {}
            }
        }
        last_eap = a.kind == EAP_MESSAGE;
    }
    if !nas
        || (acct && (status.is_none() || (matches!(status, Some(1..=3)) && session_id.is_none())))
        || (password && chunks > 0)
    {
        return Err(Attributes);
    }
    let failure;
    if !eap.is_empty() {
        if eap.len() < 5
            || eap[0] != 2
            || usize::from(u16::from_be_bytes([eap[2], eap[3]])) != eap.len()
        {
            return Err(Attributes);
        }
        failure = [4, eap[1], 0, 4];
        attrs.push(Attribute {
            kind: EAP_MESSAGE,
            value: &failure,
        });
    }
    let reply = Packet {
        code: if acct {
            Code::AccountingResponse
        } else {
            Code::AccessReject
        },
        identifier: packet.identifier,
        authenticator: packet.authenticator,
        attributes: attrs,
    };
    let mut wire = reply.encode().map_err(|_| TooLarge)?;
    if !acct {
        let tag = mac(&wire, secret).finalize().into_bytes();
        wire[22..38].copy_from_slice(&tag);
    }
    let signature = authenticator(&wire, secret);
    wire[4..20].copy_from_slice(&signature);
    Ok(Response {
        wire,
        status,
        session_id,
        framed_count,
        eap: chunks > 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // Independent Python hashlib/hmac fixtures, see tests/m0.py.
    #[test]
    fn signed_access_and_accounting_vectors() {
        let key = b"lab-interop-fixture";
        for (code, packet, response) in [
            (
                Code::AccessRequest,
                "012a0039000102030405060708090a0b0c0d0e0f20056c6162010e707269766174652d757365725012aba931cb92e01b0cb82fd96c1521a9bd",
                "032a00266ddd4e1f97edd17c7a0d20d11ed3761e50125a97ce637c675232402fddc681fdcaa7",
            ),
            (
                Code::AccountingRequest,
                "042a003ed8ca2a5e8975d5e38758b56968c23f6220056c6162010e707269766174652d757365722806000000012c11707269766174652d73657373696f6e",
                "052a0014873ba84b854b1ec8dadb6d0f197b5fea",
            ),
        ] {
            let mut bytes = hex(packet);
            assert!(process(&bytes, code, key).unwrap().wire == hex(response));
            assert_eq!(
                process(&bytes, code, b"wrong-key").err(),
                Some(DropReason::Integrity)
            );
            bytes[4] ^= 1;
            assert_eq!(
                process(&bytes, code, key).err(),
                Some(DropReason::Integrity)
            );
        }
    }
}
