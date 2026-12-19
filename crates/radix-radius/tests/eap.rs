//! Synthetic protocol vectors generated independently with Python hashlib/hmac.
//! These exercise the public wire boundary without issuing a real grant.
use hmac::{Hmac, Mac};
use md5::Md5;
use radix_radius::{Code, DropReason, Packet, dictionary::EAP_MESSAGE, verify_request};

const KEY: &[u8] = b"lab-interop-fixture";
const IDENTITY: &str = concat!(
    "012a0044000102030405060708090a0b0c0d0e0f5012b29c042d311a9cdf0067125f20bb5e1a",
    "20056c61620106616e6f6e21047031210470324f0b0207000901616e6f6e"
);
const ACK: &str = concat!(
    "012a0048000102030405060708090a0b0c0d0e0f5012c84aa7d961dfd8a7399581c109a5f456",
    "20056c61620106616e6f6e2104703121047032180773746174654f08020800060d00"
);

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn verified_identity_challenge_keeps_proxy_order_and_separate_identifiers() {
    let mut wire = hex(IDENTITY);
    let req = verify_request(&wire, Code::AccessRequest, KEY).unwrap();
    assert!(req.state.is_none());
    assert_eq!(req.eap, b"\x02\x07\0\x09\x01anon");
    let start = [1, 8, 0, 6, 13, 32];
    let challenge = req.challenge(KEY, b"state", &start).unwrap();
    assert_eq!(
        challenge,
        hex(concat!(
            "0b2a003df267024c1f8c4f34e47c3281ad1960575012b03b0e17353ab32ac55ba15889929f16",
            "2104703121047032180773746174654f08010800060d20"
        ))
    );
    assert_eq!(
        req.accept(KEY, 7, "opaque", &[0; 64], [0; 4]),
        Err(DropReason::Attributes)
    );
    assert!(req.challenge(KEY, b"", &start).is_err());
    assert!(req.challenge(KEY, &[1; 254], &start).is_err());
    assert!(req.challenge(KEY, b"state", &req.eap).is_err());
    wire[4] ^= 1;
    assert_eq!(
        verify_request(&wire, Code::AccessRequest, KEY).err(),
        Some(DropReason::Integrity)
    );
}

#[test]
fn signed_accept_carries_class_success_and_two_distinct_mppe_salts() {
    let wire = hex(ACK);
    let req = verify_request(&wire, Code::AccessRequest, KEY).unwrap();
    assert_eq!(req.state, Some(b"state".as_slice()));
    let msk = std::array::from_fn(|i| i as u8);
    // Two matching candidate salts must still yield distinct, high-bit-set salts.
    let accept = req.accept(KEY, 8, "opaque", &msk, [0; 4]).unwrap();
    assert_eq!(
        accept,
        hex(concat!(
            "022a00b684279acf2396429ee0dbdd7b854ad79c50123df5bac19b2344ef13b0788863dd5bbe",
            "210470312104703219086f70617175651a3a0000013711348000",
            "285ea7aeee0bd7ec0d31b11f80efd5c2825f0a457a6879c6e5e0fc73a19d4cba31911e82f5cdd629e44293447bc593de",
            "1a3a0000013710348001",
            "6fa5dfdd9c5a697d2ba6bd2abb3198d782cf7df001d4a7f39d0373884324cabf3a94f864c91698d10b1d102daca63240",
            "0106616e6f6e4f0603080004"
        ))
    );
    assert!(req.accept(KEY, 7, "opaque", &msk, [0; 4]).is_err());
    assert!(req.accept(KEY, 8, "", &msk, [0; 4]).is_err());
    assert_eq!(
        req.reject(KEY).unwrap(),
        hex(concat!(
            "032a003456acad6d471b2e32654af7433b6321af5012b9cbda51a3b8e7d135e9f538f66841f8",
            "21047031210470324f0604080004"
        ))
    );
}

#[test]
fn signed_vlan_matches_untagged_tunnel_vectors() {
    let wire = hex(ACK);
    let req = verify_request(&wire, Code::AccessRequest, KEY).unwrap();
    let msk = std::array::from_fn(|i| i as u8);
    let baseline = req.accept(KEY, 8, "opaque", &msk, [0; 4]).unwrap();
    for (vlan, header, tunnel) in [
        (
            1,
            "022a00c6613aa98146ca840d8d47f8bd239d3ffe501260e56ee871b252f5adc8c54ba90420a2",
            "40060000000d41060000000651040031",
        ),
        (
            10,
            "022a00c75fbdf98f9463fb4abb3d106049e6ec985012f737e2bc44ebe49bfa8459536ca941de",
            "40060000000d4106000000065105003130",
        ),
        (
            20,
            "022a00c767c789cda6a20b437f786e62e81d442f5012f7230bcca8435c2ca2ba9b0240538d20",
            "40060000000d4106000000065105003230",
        ),
        (
            4094,
            "022a00c971bdedf341e35e6d515455fb4a42bb8750125fccfa3d296f9b8b87643f8b32e12f85",
            "40060000000d41060000000651070034303934",
        ),
    ] {
        let accept = req
            .accept_with_vlan(KEY, 8, "opaque", &msk, [0; 4], vlan)
            .unwrap();
        // Keep Class, MPPE, User-Name and EAP-Success unchanged. Both
        // authenticators must cover the three added tunnel attributes.
        let mut expected = hex(header);
        expected.extend_from_slice(&baseline[38..baseline.len() - 6]);
        expected.extend(hex(tunnel));
        expected.extend_from_slice(&baseline[baseline.len() - 6..]);
        assert_eq!(accept, expected);
    }
    for invalid in [0, 4095, u16::MAX] {
        assert_eq!(
            req.accept_with_vlan(KEY, 8, "opaque", &msk, [0; 4], invalid),
            Err(DropReason::Attributes)
        );
    }
    let wire = hex(IDENTITY);
    let identity = verify_request(&wire, Code::AccessRequest, KEY).unwrap();
    assert_eq!(
        identity.accept_with_vlan(KEY, 7, "opaque", &msk, [0; 4], 10),
        Err(DropReason::Attributes)
    );
}

#[test]
fn eap_message_chunks_obey_attribute_and_packet_limits() {
    let wire = hex(ACK);
    let req = verify_request(&wire, Code::AccessRequest, KEY).unwrap();
    for size in [253u16, 254, 506, 1216, 4096] {
        let mut eap = vec![1, 9, 0, 0, 13, 0];
        eap[2..4].copy_from_slice(&size.to_be_bytes());
        eap.resize(usize::from(size), 0);
        let response = req.challenge(KEY, b"next", &eap);
        if size == 4096 {
            assert_eq!(response, Err(DropReason::TooLarge));
            continue;
        }
        let response = response.unwrap();
        let packet = Packet::decode(&response).unwrap();
        let chunks = packet
            .attributes
            .iter()
            .skip_while(|a| a.kind != EAP_MESSAGE);
        assert!(
            chunks
                .map(|a| (a.kind, a.value))
                .eq(eap.chunks(253).map(|c| (EAP_MESSAGE, c)))
        );
    }
}

fn signed(extra: &[u8]) -> Vec<u8> {
    let mut wire = hex(ACK);
    wire.truncate(43); // Through NAS-Identifier.
    wire.extend_from_slice(extra);
    let len = u16::try_from(wire.len()).unwrap();
    wire[2..4].copy_from_slice(&len.to_be_bytes());
    wire[22..38].fill(0);
    let mut mac = Hmac::<Md5>::new_from_slice(KEY).unwrap();
    mac.update(&wire);
    wire[22..38].copy_from_slice(&mac.finalize().into_bytes());
    wire
}

#[test]
fn requested_tunnel_never_overrides_the_grant_or_leaks_into_a_denial() {
    let wire = signed(&hex(
        "40060000000d4106000000065105003230180773746174654f08020800060d00",
    ));
    let req = verify_request(&wire, Code::AccessRequest, KEY).unwrap();
    let accept = req
        .accept_with_vlan(KEY, 8, "opaque", &[0; 64], [0; 4], 10)
        .unwrap();
    let reject = req.reject(KEY).unwrap();
    let challenge = req
        .challenge(KEY, b"new-state", &[1, 9, 0, 6, 13, 0])
        .unwrap();
    for wire in [&accept, &reject, &challenge] {
        let packet = Packet::decode(wire).unwrap();
        let tunnel: Vec<_> = packet
            .attributes
            .iter()
            .filter(|a| matches!(a.kind, 64 | 65 | 81))
            .map(|a| (a.kind, a.value))
            .collect();
        if packet.code == Code::AccessAccept {
            assert_eq!(
                tunnel,
                [
                    (64, &[0, 0, 0, 13][..]),
                    (65, &[0, 0, 0, 6][..]),
                    (81, &b"\x0010"[..])
                ]
            );
        } else {
            assert!(tunnel.is_empty());
        }
    }
}

#[test]
fn duplicate_state_and_noncontiguous_eap_fail_after_integrity_verification() {
    for bad in [
        "1803ff1803fe4f08020800060d00",
        "18024f08020800060d00",
        "4f0402081803ff4f0600060d00",
        "4f024f08020800060d00",
        "4f08020800070d00",
    ] {
        let wire = signed(&hex(bad));
        assert_eq!(
            verify_request(&wire, Code::AccessRequest, KEY).err(),
            Some(DropReason::Attributes)
        );
    }
    let wire = signed(&[79, 2]);
    let start = verify_request(&wire, Code::AccessRequest, KEY).unwrap();
    assert!(start.has_eap() && start.eap.is_empty());
    assert!(start.challenge(KEY, b"next", &[1, 1, 0, 5, 1]).is_ok());
    let wire = signed(&[]);
    let plain = verify_request(&wire, Code::AccessRequest, KEY).unwrap();
    assert!(!plain.has_eap());
    assert!(plain.challenge(KEY, b"next", &[1, 1, 0, 5, 1]).is_err());
}
