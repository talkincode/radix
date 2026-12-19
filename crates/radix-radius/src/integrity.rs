use crate::{
    Attribute, Code, Packet,
    dictionary::{self, CLASS, EAP_MESSAGE, Field, MESSAGE_AUTHENTICATOR, STATE, VENDOR_SPECIFIC},
    mppe,
};
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use subtle::ConstantTimeEq;

mod disconnect;
pub use disconnect::{DisconnectEvidence, DisconnectReply, DisconnectRequest, DisconnectSelectors};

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

/// Integrity-checked input. The NAS must also be registered by the caller.
/// An EAP response alone does not prove certificate ownership.
pub struct VerifiedRequest<'a> {
    pub eap: Vec<u8>,
    pub state: Option<&'a [u8]>,
    /// Exactly one canonical Radix Class value can refer to a grant. The
    /// storage layer must still confirm the NAS and current session binding.
    pub grant_id: Option<&'a str>,
    pub addresses: Vec<(std::net::IpAddr, u8)>,
    identifier: u8,
    authenticator: [u8; 16],
    proxies: Vec<Attribute<'a>>,
    username: Option<&'a [u8]>,
    has_eap: bool,
    response_id: Option<u8>,
    tls_response: bool,
    status: Option<u32>,
    session_id: Option<&'a [u8]>,
}

/// Authenticate the request and join consecutive EAP-Message attributes.
/// The caller handles EAP-TLS fragmentation across separate requests.
pub fn verify_request<'a>(
    bytes: &'a [u8],
    expected: Code,
    secret: &[u8],
) -> Result<VerifiedRequest<'a>, DropReason> {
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

    let mut proxies = vec![];
    let mut username = None;
    let mut state = None;
    let mut status = None;
    let mut session_id = None;
    let mut nas = false;
    let mut addresses = Vec::new();
    let mut classes = Vec::new();
    let mut eap = vec![];
    let mut chunks = 0;
    let mut last_eap = false;
    let mut password = false;
    for &a in &packet.attributes {
        if a.kind == STATE && (acct || state.replace(a.value).is_some()) {
            return Err(Attributes);
        }
        for f in dictionary::parse(a).ok_or(Attributes)? {
            match f {
                Field::NasAddress(_) | Field::NasIdentifier(_) => nas = true,
                Field::FramedAddress(ip) => {
                    addresses.push((ip, if ip.is_ipv4() { 32 } else { 128 }))
                }
                Field::FramedPrefix(ip, len) => addresses.push((ip.into(), len)),
                Field::Class(value) if acct => classes.push(value),
                Field::ProxyState(_) => proxies.push(a),
                Field::UserName(v) => {
                    if username.replace(v).is_some() {
                        return Err(Attributes);
                    }
                }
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
    if !eap.is_empty() && !valid_eap(&eap, 2) {
        return Err(Attributes);
    }
    let grant_id = match classes.as_slice() {
        [value]
            if value.len() == 32
                && value
                    .iter()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)) =>
        {
            std::str::from_utf8(value).ok()
        }
        _ => None,
    };
    Ok(VerifiedRequest {
        grant_id,
        addresses,
        identifier: packet.identifier,
        authenticator: packet.authenticator,
        proxies,
        state,
        username,
        status,
        session_id,
        has_eap: chunks > 0,
        response_id: eap.get(1).copied(),
        tls_response: eap.len() >= 6 && eap[4] == 13 && state.is_some(),
        eap,
    })
}

fn valid_eap(eap: &[u8], code: u8) -> bool {
    eap.len() >= 5
        && eap[0] == code
        && usize::from(u16::from_be_bytes([eap[2], eap[3]])) == eap.len()
}

impl VerifiedRequest<'_> {
    /// An empty EAP-Start still carries an EAP-Message attribute.
    pub fn has_eap(&self) -> bool {
        self.has_eap
    }

    /// Sign an Access-Challenge carrying one complete EAP-Request and
    /// opaque server state. The NAS must return that state on the next round.
    pub fn challenge(
        &self,
        secret: &[u8],
        state: &[u8],
        eap: &[u8],
    ) -> Result<Vec<u8>, DropReason> {
        if !self.has_eap || !(1..=253).contains(&state.len()) || !valid_eap(eap, 1) {
            return Err(DropReason::Attributes);
        }
        self.sign(
            secret,
            Code::AccessChallenge,
            &[Attribute {
                kind: STATE,
                value: state,
            }],
            eap,
        )
    }

    /// A rejection echoes the identifier from the verified EAP-Response.
    pub fn reject(&self, secret: &[u8]) -> Result<Vec<u8>, DropReason> {
        let failure = self.response_id.map(|id| [4, id, 0, 4]);
        self.sign(
            secret,
            Code::AccessReject,
            &[],
            failure.as_slice().as_flattened(),
        )
    }

    /// Build a reply for a completed, authorized EAP-TLS exchange. The caller
    /// must supply fresh random salt bytes and commit the grant before sending.
    /// The opaque Class reference is the grant ID. The outer User-Name, if
    /// present, is echoed for the NAS and has no authority over the grant.
    pub fn accept(
        &self,
        secret: &[u8],
        eap_id: u8,
        grant_id: &str,
        msk: &[u8; 64],
        salt: [u8; 4],
    ) -> Result<Vec<u8>, DropReason> {
        self.sign_accept(secret, eap_id, grant_id, msk, salt, None)
    }

    /// As [Self::accept], with the single VLAN authorized by the grant.
    /// Supply the VLAN from the same policy snapshot as the committed grant.
    pub fn accept_with_vlan(
        &self,
        secret: &[u8],
        eap_id: u8,
        grant_id: &str,
        msk: &[u8; 64],
        salt: [u8; 4],
        vlan: u16,
    ) -> Result<Vec<u8>, DropReason> {
        if !(1..=4094).contains(&vlan) {
            return Err(DropReason::Attributes);
        }
        self.sign_accept(secret, eap_id, grant_id, msk, salt, Some(vlan))
    }

    fn sign_accept(
        &self,
        secret: &[u8],
        eap_id: u8,
        grant_id: &str,
        msk: &[u8; 64],
        salt: [u8; 4],
        vlan: Option<u16>,
    ) -> Result<Vec<u8>, DropReason> {
        if !self.tls_response
            || self.response_id != Some(eap_id)
            || !(1..=253).contains(&grant_id.len())
        {
            return Err(DropReason::Attributes);
        }
        let (recv, send) = mppe::keys(secret, &self.authenticator, msk, salt);
        let mut attrs = vec![
            Attribute {
                kind: CLASS,
                value: grant_id.as_bytes(),
            },
            Attribute {
                kind: VENDOR_SPECIFIC,
                value: &recv,
            },
            Attribute {
                kind: VENDOR_SPECIFIC,
                value: &send,
            },
        ];
        if let Some(value) = self.username {
            attrs.push(Attribute { kind: 1, value });
        }
        // RFC 3580 §3.31. A single tunnel uses Tag 0. The VLAN ID is a
        // decimal string while the type and medium are 24-bit integers.
        let group = vlan.map(|id| format!("\0{id}"));
        if let Some(group) = &group {
            attrs.extend([
                Attribute {
                    kind: dictionary::TUNNEL_TYPE,
                    value: &[0, 0, 0, 13], // VLAN
                },
                Attribute {
                    kind: dictionary::TUNNEL_MEDIUM_TYPE,
                    value: &[0, 0, 0, 6], // IEEE 802
                },
                Attribute {
                    kind: dictionary::TUNNEL_PRIVATE_GROUP_ID,
                    value: group.as_bytes(),
                },
            ]);
        }
        self.sign(secret, Code::AccessAccept, &attrs, &[3, eap_id, 0, 4])
    }

    fn sign(
        &self,
        secret: &[u8],
        code: Code,
        extra: &[Attribute<'_>],
        eap: &[u8],
    ) -> Result<Vec<u8>, DropReason> {
        let accounting = code == Code::AccountingResponse;
        if accounting != self.status.is_some() {
            return Err(DropReason::WrongPort);
        }
        if secret.is_empty() {
            return Err(DropReason::Integrity);
        }
        let mut attributes = Vec::new();
        if !accounting {
            // RFC 3579 §3.2. Compute this tag with the request authenticator
            // and the placeholder zeroed, then sign the complete response.
            attributes.push(Attribute {
                kind: MESSAGE_AUTHENTICATOR,
                value: &[0; 16],
            });
        }
        attributes.extend_from_slice(&self.proxies);
        attributes.extend_from_slice(extra);
        attributes.extend(eap.chunks(253).map(|value| Attribute {
            kind: EAP_MESSAGE,
            value,
        }));
        let reply = Packet {
            code,
            identifier: self.identifier,
            authenticator: self.authenticator,
            attributes,
        };
        let mut wire = reply.encode().map_err(|_| DropReason::TooLarge)?;
        if !accounting {
            let tag = mac(&wire, secret).finalize().into_bytes();
            wire[22..38].copy_from_slice(&tag);
        }
        let signature = authenticator(&wire, secret);
        wire[4..20].copy_from_slice(&signature);
        Ok(wire)
    }
}

/// Preserve the M0 rejection and accounting paths. Commit the observation
/// before transmitting an Accounting-Response.
pub fn process<'a>(
    bytes: &'a [u8],
    expected: Code,
    secret: &[u8],
) -> Result<Response<'a>, DropReason> {
    verify_request(bytes, expected, secret)?.baseline_response(secret)
}

impl<'a> VerifiedRequest<'a> {
    /// Sign the default rejection or accounting acknowledgment after verification.
    /// Callers still need to persist the observation before sending this reply.
    pub fn baseline_response(&self, secret: &[u8]) -> Result<Response<'a>, DropReason> {
        let wire = if self.status.is_some() {
            self.sign(secret, Code::AccountingResponse, &[], &[])?
        } else {
            self.reject(secret)?
        };
        Ok(Response {
            wire,
            status: self.status,
            session_id: self.session_id,
            framed_count: self.addresses.len(),
            eap: self.has_eap,
        })
    }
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
