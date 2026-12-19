//! A first, pure policy boundary. Call only after successful certificate validation.
//! No outer EAP identity, MAC address, external directory or license is an input.

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Credential<'a> {
    pub issuer_id: &'a str,
    pub serial: &'a [u8],
}

pub struct Enrollment<'a> {
    pub credential: Credential<'a>,
    pub user_enabled: bool,
    pub device_enabled: bool,
    pub revoked: bool,
    pub vlan: Option<u16>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Deny {
    Unregistered,
    Revoked,
    Disabled,
    NoMatchingPolicy,
}

/// Return the assigned VLAN, with no implicit default network.
/// The caller supplies an enrollment from a single authoritative snapshot.
pub fn authorize(
    verified: Credential<'_>,
    enrollment: Option<&Enrollment<'_>>,
) -> Result<u16, Deny> {
    let record = enrollment
        .filter(|r| {
            r.credential == verified
                && !verified.issuer_id.is_empty()
                && !verified.serial.is_empty()
        })
        .ok_or(Deny::Unregistered)?;
    if record.revoked {
        return Err(Deny::Revoked);
    }
    if !record.user_enabled || !record.device_enabled {
        return Err(Deny::Disabled);
    }
    record
        .vlan
        .filter(|v| (1..=4094).contains(v))
        .ok_or(Deny::NoMatchingPolicy)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_implicit_allow() {
        let key = Credential {
            issuer_id: "ca",
            serial: &[1],
        };
        let mut record = Enrollment {
            credential: key,
            user_enabled: true,
            device_enabled: true,
            revoked: false,
            vlan: None,
        };
        assert_eq!(authorize(key, None), Err(Deny::Unregistered));
        assert_eq!(
            authorize(
                Credential {
                    issuer_id: "other",
                    ..key
                },
                Some(&record)
            ),
            Err(Deny::Unregistered)
        );
        for vlan in [None, Some(0), Some(4095)] {
            record.vlan = vlan;
            assert_eq!(authorize(key, Some(&record)), Err(Deny::NoMatchingPolicy));
        }
        record.vlan = Some(10);
        record.device_enabled = false;
        assert_eq!(authorize(key, Some(&record)), Err(Deny::Disabled));
        record.device_enabled = true;
        record.user_enabled = false;
        assert_eq!(authorize(key, Some(&record)), Err(Deny::Disabled));
    }
}
