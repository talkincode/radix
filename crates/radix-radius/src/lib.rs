//! RADIUS datagrams. [Packet::decode] checks framing only. Use [verify_request]
//! before making an EAP decision, or [process] for the original rejection and
//! accounting paths. Never log attribute values, key material or authenticators.
pub mod dictionary;
mod integrity;
mod mppe;
pub use integrity::{
    DisconnectEvidence, DisconnectReply, DisconnectRequest, DisconnectSelectors, DropReason,
    Response, VerifiedRequest, process, verify_request,
};

const HEADER: usize = 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Code {
    AccessRequest = 1,
    AccessAccept = 2,
    AccessReject = 3,
    AccountingRequest = 4,
    AccountingResponse = 5,
    AccessChallenge = 11,
}

impl Code {
    fn max_len(self) -> usize {
        match self {
            // RFC 2866 §3 specifies a different ceiling for accounting.
            Self::AccountingRequest | Self::AccountingResponse => 4095,
            _ => 4096,
        }
    }
}

impl TryFrom<u8> for Code {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::AccessRequest),
            2 => Ok(Self::AccessAccept),
            3 => Ok(Self::AccessReject),
            4 => Ok(Self::AccountingRequest),
            5 => Ok(Self::AccountingResponse),
            11 => Ok(Self::AccessChallenge),
            _ => Err(Error::UnsupportedCode),
        }
    }
}

/// Errors intentionally carry no packet data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    UnsupportedCode,
    Truncated,
    PacketLength,
    AttributeLength,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RADIUS framing error: {self:?}")
    }
}

impl std::error::Error for Error {}

/// Attribute values borrow the input buffer and may contain sensitive data.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Attribute<'a> {
    pub kind: u8,
    pub value: &'a [u8],
}

/// Attributes retain wire order, including repeats and unknown types.
/// Deliberately omits Debug to avoid exposing authenticators or values.
#[derive(Eq, PartialEq)]
pub struct Packet<'a> {
    pub code: Code,
    pub identifier: u8,
    pub authenticator: [u8; 16],
    pub attributes: Vec<Attribute<'a>>,
}

impl<'a> Packet<'a> {
    /// Decode one UDP datagram, ignoring padding outside its declared length.
    pub fn decode(datagram: &'a [u8]) -> Result<Self, Error> {
        let header = datagram.get(..HEADER).ok_or(Error::Truncated)?;
        let code = Code::try_from(header[0])?;
        let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
        if !(HEADER..=code.max_len()).contains(&len) {
            return Err(Error::PacketLength);
        }
        let mut body = datagram.get(HEADER..len).ok_or(Error::Truncated)?;
        let mut authenticator = [0; 16];
        authenticator.copy_from_slice(&header[4..]);
        let mut attributes = Vec::new();
        while !body.is_empty() {
            let size = usize::from(*body.get(1).ok_or(Error::AttributeLength)?);
            // A two-byte TLV is valid framing, e.g. EAP-Start (RFC 3579 §2.1).
            let value = body.get(2..size).ok_or(Error::AttributeLength)?;
            attributes.push(Attribute {
                kind: body[0],
                value,
            });
            body = &body[size..];
        }
        Ok(Self {
            code,
            identifier: header[1],
            authenticator,
            attributes,
        })
    }

    /// Serialize without padding. The caller supplies the authenticator.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut bytes = vec![self.code as u8, self.identifier, 0, 0];
        bytes.extend_from_slice(&self.authenticator);
        for attr in &self.attributes {
            let size = u8::try_from(attr.value.len())
                .ok()
                .and_then(|len| len.checked_add(2))
                .ok_or(Error::AttributeLength)?;
            if bytes.len() + usize::from(size) > self.code.max_len() {
                return Err(Error::PacketLength);
            }
            bytes.extend_from_slice(&[attr.kind, size]);
            bytes.extend_from_slice(attr.value);
        }
        let len = u16::try_from(bytes.len()).map_err(|_| Error::PacketLength)?;
        bytes[2..4].copy_from_slice(&len.to_be_bytes());
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(code: u8, len: u16) -> Vec<u8> {
        let [hi, lo] = len.to_be_bytes();
        let mut wire = vec![code, 42, hi, lo];
        wire.extend_from_slice(&[7; 16]);
        wire
    }

    #[test]
    fn round_trip_codes_repeats_and_empty_eap_start() {
        for code in [1, 2, 3, 4, 5, 11] {
            let mut wire = frame(code, 28);
            wire.extend_from_slice(&[79, 2, 240, 3, 0, 240, 3, 1]);
            let packet = Packet::decode(&wire).unwrap();
            assert_eq!(packet.code as u8, code);
            assert_eq!(packet.identifier, 42);
            assert_eq!(packet.attributes.len(), 3);
            assert!(packet.attributes[0].value.is_empty());
            assert!(packet.encode().unwrap() == wire);
        }
    }

    #[test]
    fn padding_is_ignored_and_cannot_complete_a_truncated_tlv() {
        let mut wire = frame(1, 20);
        wire.extend_from_slice(&[1, 3, 42]);
        assert!(Packet::decode(&wire).unwrap().encode().unwrap() == frame(1, 20));
        wire[3] = 22;
        assert_eq!(Packet::decode(&wire).err(), Some(Error::AttributeLength));
    }

    #[test]
    fn rejects_truncated_and_invalid_inputs() {
        let mut wire = frame(1, 23);
        wire.extend_from_slice(&[1, 3, 42]);
        for end in 0..wire.len() {
            assert_eq!(Packet::decode(&wire[..end]).err(), Some(Error::Truncated));
        }
        assert_eq!(
            Packet::decode(&frame(1, 19)).err(),
            Some(Error::PacketLength)
        );
        assert_eq!(
            Packet::decode(&frame(0, 20)).err(),
            Some(Error::UnsupportedCode)
        );
        for size in [0, 1, 2, 4, 255] {
            wire[21] = size;
            assert_eq!(Packet::decode(&wire).err(), Some(Error::AttributeLength));
        }
    }

    #[test]
    fn packet_and_attribute_limits_apply_in_both_directions() {
        for (code, limit) in [(1, 4096), (4, 4095), (5, 4095)] {
            let mut packet = Packet::decode(&frame(code, 20)).unwrap().encode().unwrap();
            packet[2..4].copy_from_slice(&u16::to_be_bytes(limit));
            for _ in 0..15 {
                packet.extend_from_slice(&[240, 255]);
                packet.extend_from_slice(&[0; 253]);
            }
            let last = usize::from(limit) - packet.len();
            packet.extend_from_slice(&[240, u8::try_from(last).unwrap()]);
            packet.resize(usize::from(limit), 0);
            let mut decoded = Packet::decode(&packet).unwrap();
            assert!(decoded.encode().unwrap() == packet);
            decoded.attributes.push(Attribute {
                kind: 79,
                value: &[],
            });
            assert_eq!(decoded.encode().err(), Some(Error::PacketLength));
            decoded.attributes[0].value = &[0; 254];
            assert_eq!(decoded.encode().err(), Some(Error::AttributeLength));
            assert_eq!(
                Packet::decode(&frame(code, limit + 1)).err(),
                Some(Error::PacketLength)
            );
        }
    }
}
