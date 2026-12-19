# RouterOS hardware pilot

**Pending hardware validation.** M0 can exchange signed rejections and accounting packets on UDP. [M1](m1.md#evidence-and-gaps) and [M2](m2.md#evidence-and-gaps) cover certificate decisions, VLAN responses and session tracking in a lab. Verify these separately on the RB4011. Keep production management and access ports unchanged.

Rehearse the observation sequence with the [isolated virtual VLANs](ipv6.md#isolated-virtual-vlans). The harness controls port membership. Keep these software results separate from the hardware records below.

## Prepare an isolated lab

- Record the model, RouterOS version, switch chip or Wi-Fi driver, topology, uplink, management network, VLANs and DHCP ranges. Back up the configuration and verify an independent management path and local administrator access.
- Run the test server on a separate Linux host. Select two isolated wired access ports. Verify tagged uplinks, the management port and recovery before checking VLAN filtering on the test bridge. Limit the first trial to `service=dot1x` and `auth-types=dot1x`. Disable MAC fallback and keep router administrator login separate.
- For the RadSec phase verify client certificates, server name and mutual trust independently. Map each NAS by certificate. RouterOS uses the fixed RadSec value `radsec`. Check the actual NAS port for UDP Disconnect. Record RadSec reuse and disconnect results by service and version.
- Test wireless separately. Verify EAP accounting settings, wireless VLAN attributes and fast roaming caches. Count full reauthentication only when the server receives a fresh exchange.

## TLS interoperability

RouterOS hybrid RadSec support is **unknown** until verified on the target version. For [A12](post-quantum.md#acceptance-evidence), record the supplicant's EAP-TLS result and the router's RadSec result independently. Include the negotiated TLS version, group, mode and fragment count where applicable. Associate each A08–A11 run with those observations. Mark UDP transport as inapplicable for TLS.

Use a known hybrid-capable reference peer to test strict mode separately. If RouterOS offers only classical groups, verify that `preferred` records classical negotiation and `required` rejects the connection without retrying over UDP. This rejection verifies policy enforcement only. Keep hybrid interoperability open for that router.

## Address family checks

Start with an IPv4-only baseline. Repeat on IPv6 only and dual stack following the [address family design](ipv6.md). Record the source family and transport from NAS to Radix, management and enrollment families, endpoint VLAN and application traffic family. Identify RA, SLAAC or DHCPv6 providers and check that traffic takes the intended route.

| Scenario | Procedure and expected result | Evidence |
| --- | --- | --- |
| A08 IPv6 only | Eliminate IPv4 fallback. Exercise DNS, admin login and enrollment. Verify authentication, accounting and disconnection separately over UDP and RadSec. Record CoA, Disconnect and connection reuse by device capability. | Pending |
| A09 Dual-stack isolation | Check A and B's VLANs and addresses. Force each family to reach authorized services and attempt a prohibited cross-VLAN test resource. Allowed requests succeed and prohibited requests fail. | Pending |
| A10 Address rotation | Rotate a temporary IPv6 address under one grant. Compare old expiry, new address and grant ID. Replay address reuse and a delayed Stop in the lab. Other sessions remain intact. | Pending |
| A11 Dual-stack revocation | Establish continuous traffic over both families. Revoke only A and trigger enforcement. Record NAS state, acknowledgment, existing flows and new requests separately. A loses both paths and fails full reauthentication. B keeps both paths. | Pending |

Unauthorized access through either family fails the test. Mark unsupported capabilities and missing observations explicitly. Store sanitized evidence and leave unknown results open.

## Pilot record

Record commit, timestamp, anonymized device aliases, NAS state and endpoint observations for each run. Treat blank fields as unknown.

| Step | Passing result | Evidence |
| --- | --- | --- |
| Enrollment | Registration succeeds without protected access. Expired invitation fails. | Pending |
| A12 TLS policy | Compare classical and hybrid runs, including fragment loss, retries and a policy change on a reused RadSec connection. Record per-peer results. | Pending |
| A13 Issuer rotation | Renew A under the new issuer. Verify B remains connected and revoked credentials stay denied after trust rollback. | Pending |
| Two devices | Same anonymous outer identity, different certificates. A enters VLAN 10 and B enters VLAN 20. Verify bridge ports, addresses, allowed resources and isolation. | Pending |
| Revoke A | Record commit and published policy versions. Compare disconnect acknowledgment, NAS sessions and endpoint results. B stays connected. | Pending |
| Restart | A fails reauthentication and B works. Exercise power loss separately. | Pending |
| Rollback | Restore configuration through independent management. Revoked credentials remain denied. | Pending |

If a device enters the wrong VLAN, the wrong device disconnects or a revoked credential succeeds, isolate affected ports immediately. Verify that revocations have reached the previous system before restoring service.

RouterOS manuals · [Dot1X](https://manual.mikrotik.com/docs/cli-reference/interface/dot1x/server/) · [RADIUS](https://manual.mikrotik.com/docs/authentication-authorization-accounting/radius/) · [WiFi](https://manual.mikrotik.com/docs/cli-reference/interface/wifi/security/)
