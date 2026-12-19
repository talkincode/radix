//! EAP-TLS flights, starting at the flags byte. The exchange checks the EAP
//! identifier and handles retransmissions before delivering a new response.

const LENGTH: u8 = 0x80;
const MORE: u8 = 0x40;
const MAX_BYTES: usize = 64 * 1024;
const MAX_FRAGMENTS: usize = 256;
const INVALID: &str = "reject_fragment";

#[derive(Debug, PartialEq, Eq)]
pub enum Input {
    Ack,
    More,
    Complete(Vec<u8>),
}

enum Transfer {
    Idle,
    Receiving {
        total: usize,
        count: usize,
        data: Vec<u8>,
    },
    Sending {
        data: Vec<u8>,
        offset: usize,
        acknowledged: bool,
    },
}

pub struct Fragments {
    size: usize,
    transfer: Transfer,
}

impl Fragments {
    pub fn new(size: usize) -> Self {
        Self {
            size,
            transfer: Transfer::Idle,
        }
    }

    /// Parse a peer response. RFC 5216 section 3.2 reserves the low six bits.
    /// RFC 9190 section 2.1.9 permits a peer to include a length on a single
    /// fragment. If a length is repeated it must still describe the same flight.
    pub fn receive(&mut self, payload: &[u8]) -> Result<Input, &'static str> {
        let (&flags, mut bytes) = payload.split_first().ok_or(INVALID)?;
        let more = flags & MORE != 0;
        let length = if flags & LENGTH != 0 {
            let (len, rest) = bytes.split_first_chunk::<4>().ok_or(INVALID)?;
            bytes = rest;
            Some(u32::from_be_bytes(*len) as usize)
        } else {
            None
        };
        if bytes.is_empty() {
            if more || length.unwrap_or(0) != 0 {
                return Err(INVALID);
            }
            match &mut self.transfer {
                Transfer::Idle => (),
                Transfer::Sending { acknowledged, .. } if !*acknowledged => *acknowledged = true,
                _ => return Err(INVALID),
            }
            return Ok(Input::Ack);
        }

        let (total, used, count) = match &self.transfer {
            Transfer::Idle if more => (length.ok_or(INVALID)?, 0, 1),
            Transfer::Idle => (length.unwrap_or(bytes.len()), 0, 1),
            Transfer::Receiving { total, count, data } => (*total, data.len(), count + 1),
            Transfer::Sending { .. } => return Err(INVALID),
        };
        let received = used.checked_add(bytes.len()).ok_or(INVALID)?;
        if total > MAX_BYTES
            || length.is_some_and(|n| n != total)
            || received > total
            || more != (received < total)
            || count + usize::from(more) > MAX_FRAGMENTS
        {
            return Err(INVALID);
        }

        // Grow with actual progress, never with an untrusted length alone.
        let mut data = match std::mem::replace(&mut self.transfer, Transfer::Idle) {
            Transfer::Receiving { data, .. } => data,
            _ => Vec::new(),
        };
        data.extend_from_slice(bytes);
        if more {
            self.transfer = Transfer::Receiving { total, count, data };
            Ok(Input::More)
        } else {
            Ok(Input::Complete(data))
        }
    }

    /// Start a flight and return its first fragment. The exchange emits its
    /// own empty ACK when receive() returns Input::More.
    pub fn send(&mut self, bytes: Vec<u8>) -> Result<Vec<u8>, &'static str> {
        if !matches!(self.transfer, Transfer::Idle)
            || bytes.is_empty()
            || bytes.len() > MAX_BYTES
            || self.size == 0
            || bytes.len().div_ceil(self.size) > MAX_FRAGMENTS
        {
            return Err(INVALID);
        }
        self.transfer = Transfer::Sending {
            data: bytes,
            offset: 0,
            acknowledged: true,
        };
        self.next()
    }

    pub fn pending(&self) -> bool {
        matches!(self.transfer, Transfer::Sending { .. })
    }

    pub(crate) fn next(&mut self) -> Result<Vec<u8>, &'static str> {
        let Transfer::Sending {
            data,
            offset,
            acknowledged,
        } = &mut self.transfer
        else {
            return Err(INVALID);
        };
        if !*acknowledged {
            return Err(INVALID);
        }
        let end = offset.saturating_add(self.size).min(data.len());
        let mut fragment = Vec::with_capacity(end - *offset + 5);
        if end == data.len() {
            fragment.push(0);
        } else if *offset == 0 {
            fragment.push(LENGTH | MORE);
            fragment.extend_from_slice(&(data.len() as u32).to_be_bytes());
        } else {
            fragment.push(MORE);
        }
        fragment.extend_from_slice(&data[*offset..end]);
        if end == data.len() {
            self.transfer = Transfer::Idle;
        } else {
            *offset = end;
            *acknowledged = false;
        }
        Ok(fragment)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_lengths_and_reserved_bits() {
        let mut f = Fragments::new(2);
        assert_eq!(f.send(vec![1, 2]).unwrap(), [0, 1, 2]);
        assert_eq!(f.receive(&[0x3f, 1, 2]), Ok(Input::Complete(vec![1, 2])));
        assert_eq!(
            f.receive(&[LENGTH, 0, 0, 0, 1, 7]),
            Ok(Input::Complete(vec![7]))
        );
        assert_eq!(f.receive(&[LENGTH, 0, 0, 0, 0]), Ok(Input::Ack));
        assert_eq!(f.receive(&[0]), Ok(Input::Ack));
        assert!(!f.pending());
    }

    #[test]
    fn acknowledgments_gate_each_fragment() {
        let mut f = Fragments::new(2);
        assert_eq!(
            f.send(vec![1, 2, 3, 4, 5]).unwrap(),
            [LENGTH | MORE, 0, 0, 0, 5, 1, 2]
        );
        assert!(f.pending());
        assert_eq!(f.next(), Err(INVALID));
        assert_eq!(f.send(vec![7]), Err(INVALID));
        assert_eq!(f.receive(&[0, 2]), Err(INVALID));
        assert_eq!(f.receive(&[0]), Ok(Input::Ack));
        assert_eq!(f.receive(&[0]), Err(INVALID));
        assert_eq!(f.next().unwrap(), [MORE, 3, 4]);
        assert_eq!(f.receive(&[0]), Ok(Input::Ack));
        assert_eq!(f.next().unwrap(), [0, 5]);
        assert!(!f.pending());
        assert_eq!(f.next(), Err(INVALID));
    }

    #[test]
    fn reject_inconsistent_lengths_without_advancing() {
        let mut f = Fragments::new(2);
        for invalid in [
            &[][..],
            &[LENGTH, 0, 0, 0],
            &[LENGTH, 0, 0, 0, 1],
            &[LENGTH, 0, 0, 0, 1, 2, 3],
            &[MORE, 1],
            &[LENGTH | MORE, 0, 0, 0, 2],
            &[LENGTH | MORE, 0, 0, 0, 1, 1],
            &[LENGTH | MORE, 0, 1, 0, 1, 1],
        ] {
            assert_eq!(f.receive(invalid), Err(INVALID));
        }
        assert_eq!(f.receive(&[LENGTH | MORE, 0, 0, 0, 3, 1]), Ok(Input::More));
        assert_eq!(f.send(vec![7]), Err(INVALID));
        assert_eq!(f.receive(&[0]), Err(INVALID));
        assert_eq!(f.receive(&[0, 2]), Err(INVALID));
        assert_eq!(f.receive(&[MORE, 2, 3]), Err(INVALID));
        assert_eq!(f.receive(&[0, 2, 3, 4]), Err(INVALID));
        assert_eq!(f.receive(&[LENGTH | MORE, 0, 0, 0, 4, 2]), Err(INVALID));
        assert_eq!(f.receive(&[LENGTH | MORE, 0, 0, 0, 3, 2]), Ok(Input::More));
        assert_eq!(f.receive(&[0, 3]), Ok(Input::Complete(vec![1, 2, 3])));
    }

    #[test]
    fn byte_and_count_limits_apply_in_both_directions() {
        let mut sender = Fragments::new(256);
        let mut receiver = Fragments::new(256);
        assert_eq!(Fragments::new(0).send(vec![1]), Err(INVALID));
        assert_eq!(
            Fragments::new(1).send(vec![1; MAX_FRAGMENTS + 1]),
            Err(INVALID)
        );
        assert_eq!(sender.send(Vec::new()), Err(INVALID));
        assert_eq!(sender.send(vec![1; MAX_BYTES + 1]), Err(INVALID));
        let mut fragment = sender.send(vec![1; MAX_BYTES]).unwrap();
        while sender.pending() {
            assert_eq!(receiver.receive(&fragment), Ok(Input::More));
            assert_eq!(sender.receive(&[0]), Ok(Input::Ack));
            fragment = sender.next().unwrap();
        }
        assert_eq!(receiver.receive(&[MORE, 1]), Err(INVALID));
        assert_eq!(
            receiver.receive(&fragment),
            Ok(Input::Complete(vec![1; MAX_BYTES]))
        );
    }
}
