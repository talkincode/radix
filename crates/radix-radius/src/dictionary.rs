//! Supported subset of the RADIUS and MikroTik dictionaries. Unknown fields stay opaque.
use super::Attribute;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const STATE: u8 = 24;
pub const CLASS: u8 = 25;
pub const VENDOR_SPECIFIC: u8 = 26;
pub const PROXY_STATE: u8 = 33;
pub const TUNNEL_TYPE: u8 = 64;
pub const TUNNEL_MEDIUM_TYPE: u8 = 65;
pub const EAP_MESSAGE: u8 = 79;
pub const MESSAGE_AUTHENTICATOR: u8 = 80;
pub const TUNNEL_PRIVATE_GROUP_ID: u8 = 81;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Field<'a> {
    UserName(&'a [u8]),
    Password,
    NasAddress(IpAddr),
    NasIdentifier(&'a [u8]),
    FramedAddress(IpAddr),
    FramedPrefix(Ipv6Addr, u8),
    Class(&'a [u8]),
    ProxyState(&'a [u8]),
    AcctStatus(u32),
    SessionId(&'a [u8]),
    Eap(&'a [u8]),
    MessageAuthenticator(&'a [u8; 16]),
    MikroTikGroup(&'a [u8]),
    MikroTikRateLimit(&'a [u8]),
    Unknown,
}

fn vendor(mut value: &[u8]) -> Option<Vec<Field<'_>>> {
    let id = u32::from_be_bytes(value.get(..4)?.try_into().ok()?);
    value = &value[4..];
    if id == 0 || value.is_empty() {
        return None;
    }
    if id != 14988 {
        return Some(vec![Field::Unknown]);
    }
    let mut out = vec![];
    while !value.is_empty() {
        let size = usize::from(*value.get(1)?);
        if size < 3 {
            return None;
        }
        let data = value.get(2..size)?;
        out.push(match value[0] {
            3 => Field::MikroTikGroup(data),
            8 => Field::MikroTikRateLimit(data),
            _ => Field::Unknown,
        });
        value = &value[size..];
    }
    Some(out)
}

fn prefix(value: &[u8]) -> Option<Field<'_>> {
    let bits = *value.get(1)?;
    let bytes = &value[2..];
    if value[0] != 0 || bits > 128 || bytes.len() > 16 || bytes.len() * 8 < usize::from(bits) {
        return None;
    }
    let mut ip = [0u8; 16];
    ip[..bytes.len()].copy_from_slice(bytes);
    let ip = Ipv6Addr::from(ip);
    if ip.to_bits().checked_shl(bits.into()).unwrap_or(0) != 0 {
        return None;
    }
    Some(Field::FramedPrefix(ip, bits))
}

/// Preserve order and repeated subattributes. None means invalid known data.
pub fn parse(attr: Attribute<'_>) -> Option<Vec<Field<'_>>> {
    let v = attr.value;
    if v.is_empty() && attr.kind != EAP_MESSAGE {
        return None;
    }
    Some(vec![match attr.kind {
        0 => return None,
        1 => Field::UserName(v),
        2 if v.len() <= 128 && v.len().is_multiple_of(16) => Field::Password,
        3 if v.len() == 17 => Field::Password,
        2 | 3 => return None,
        4 | 8 => {
            let ip = Ipv4Addr::from(<[u8; 4]>::try_from(v).ok()?).into();
            if attr.kind == 4 {
                Field::NasAddress(ip)
            } else {
                Field::FramedAddress(ip)
            }
        }
        CLASS => Field::Class(v),
        VENDOR_SPECIFIC => return vendor(v),
        32 => Field::NasIdentifier(v),
        PROXY_STATE => Field::ProxyState(v),
        40 => Field::AcctStatus(u32::from_be_bytes(v.try_into().ok()?)),
        44 => Field::SessionId(v),
        EAP_MESSAGE => Field::Eap(v),
        MESSAGE_AUTHENTICATOR => Field::MessageAuthenticator(v.try_into().ok()?),
        95 | 168 => {
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(v).ok()?).into();
            if attr.kind == 95 {
                Field::NasAddress(ip)
            } else {
                Field::FramedAddress(ip)
            }
        }
        97 => prefix(v)?,
        _ => Field::Unknown,
    }])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vendor_subfields_and_prefix_boundaries() {
        let vsa = |v| parse(Attribute { kind: 26, value: v });
        assert!(
            vsa(&[0, 0, 58, 140, 3, 3, 65, 8, 3, 66])
                == Some(vec![
                    Field::MikroTikGroup(b"A"),
                    Field::MikroTikRateLimit(b"B")
                ])
        );
        assert!(vsa(&[0, 0, 58, 140, 3, 4, 65]).is_none());
        assert!(prefix(&[0, 9, 255, 128]).is_some());
        for v in [&[0, 9, 255, 129][..], &[1, 0], &[0, 129], &[0, 17, 0, 0]] {
            assert!(prefix(v).is_none());
        }
    }
}
