# RouterOS hardware pilot

**Pending hardware validation.** M0 can exchange signed rejections and accounting packets on UDP. [M1](m1.md#evidence-and-gaps) and [M2](m2.md#evidence-and-gaps) cover certificate decisions, VLAN responses and session tracking in a lab. Verify these separately on the RB4011. Keep production management and access ports unchanged.

Rehearse the observation sequence with the [isolated virtual VLANs](ipv6.md#isolated-virtual-vlans). The harness controls port membership. Keep these software results separate from the hardware records below.

## Prepare an isolated lab

- Record the model, RouterOS version, switch chip or Wi-Fi driver, topology, uplink, management network, VLANs and DHCP ranges. Back up the configuration and verify an independent management path and local administrator access.
- Run the test server on a separate Linux host. Select two isolated wired access ports. Verify tagged uplinks, the management port and recovery before checking VLAN filtering on the test bridge. Use RSTP or MSTP on the pilot bridge and mark end-device ports as edge ports. Limit the first trial to `service=dot1x` and `auth-types=dot1x`. Disable MAC fallback and keep router administrator login separate.
- For the RadSec phase verify client certificates, server name and mutual trust independently. Map each NAS by certificate. RouterOS uses the fixed RadSec value `radsec`. Check the actual NAS port for UDP Disconnect. Record RadSec reuse and disconnect results by service and version.
- Test wireless separately. Verify EAP accounting settings, wireless VLAN attributes and fast roaming caches. Count full reauthentication only when the server receives a fresh exchange.

## TLS interoperability

RouterOS hybrid RadSec support is **unknown** until verified on the target version. For [A12](post-quantum.md#acceptance-evidence), record the supplicant's EAP-TLS result and the router's RadSec result independently. Include the negotiated TLS version, group, mode and fragment count where applicable. Associate each A08–A11 run with those observations. Mark UDP transport as inapplicable for TLS.

Use a known hybrid-capable reference peer to test strict mode separately. If RouterOS offers only classical groups, verify that `preferred` records classical negotiation and `required` rejects the connection without retrying over UDP. This rejection verifies policy enforcement only. Keep hybrid interoperability open for that router.

## Address family checks

Start with an IPv4-only baseline. Repeat on IPv6 only and dual stack following the [address family design](ipv6.md). Record the source family and transport from NAS to Radix, management and enrollment families, endpoint VLAN and application traffic family. Identify RA, SLAAC or DHCPv6 providers and check that traffic takes the intended route.

| Scenario | Procedure and expected result | Evidence |
| --- | --- | --- |
| A08 IPv6 only | Eliminate IPv4 fallback. Exercise DNS, enrollment, renewal, management HTTPS and audit queries. Keep router login separate. Verify authentication, accounting and disconnection separately over UDP and RadSec. Record CoA, Disconnect and connection reuse by device capability. | [IPv6-only RADIUS/UDP evidence](field-evidence/a08-ipv6-udp-routeros-2026-12-22.md) (passed: auth, `TLS1.3/X25519MLKEM768`, accounting, full-selector `Disconnect-ACK`, `reject_revoked` on `family=6`); [IPv6 RadSec probe](field-evidence/a08-a12-ipv6-radsec-routeros-2026-12-22.md) (blocked: RouterOS `7.25.3` offers TLS 1.2 without RFC 7627 EMS). DNS and HTTPS pending |
| A09 Dual-stack isolation | Check A and B's VLANs and addresses. Force each family to reach authorized services and attempt a prohibited cross-VLAN test resource. Allowed requests succeed and prohibited requests fail. | [RB4011 `7.25.3` dual-device evidence](field-evidence/a05-a06-a09-a11-a12-routeros-2026-12-22.md) (gateways reachable and cross-VLAN blocked on both IPv4 and IPv6). Other profiles pending |
| A10 Address rotation | Rotate a temporary IPv6 address under one grant. Record address deprecation and expiry on the client separately from session closure. Compare a local grant alias across both addresses and verify unchanged `Class` on Start, Interim-Update and Stop. Replay address reuse and a delayed Stop in the lab. Other sessions remain intact. | [RB4011 `7.25.3` IPv6 rotation evidence](field-evidence/a10-ipv6-rotation-routeros-2026-12-22.md) (session continuity and cross-VLAN host block verified; `Interim-Update` `Class` remains synthetic) |
| A11 Dual-stack revocation | Establish continuous traffic over both families. Revoke only A. Record any separately authorized enforcement action on the test NAS. Record NAS state, acknowledgment, existing flows and new requests separately. A loses both paths and fails full reauthentication. B keeps both paths. | [Wired `7.22.3` observations](field-evidence/a06-routeros-2026-12-19.md#independent-endpoint-checks), [RB4011 `7.25.3` single-device](field-evidence/a06-a11-routeros-single-device-2026-12-22.md), [dual-device](field-evidence/a05-a06-a09-a11-a12-routeros-2026-12-22.md), and [full-selector Disconnect-ACK](field-evidence/a06-a11-routeros-disconnect-ack-2026-12-22.md). Other profiles pending |

Unauthorized access through either family fails the test. Mark unsupported capabilities and missing observations explicitly. Store sanitized evidence and leave unknown results open.

## Verified wired Disconnect

On an RB4011iGS+ with RouterOS 7.22.3 (and re-confirmed on RouterOS 7.25.3 in [2026-12-22 full-selector Disconnect-ACK evidence](field-evidence/a06-a11-routeros-disconnect-ack-2026-12-22.md)), the [accounting selector profile](m3.md#require-the-accounting-selectors) removed one wired 802.1X session after an authenticated IPv4/UDP Disconnect-ACK. Before sending, the operator matched the live session ID to an authenticated accounting packet and its Radix grant. A request with NAS-Identifier and Acct-Session-Id alone returned NAK in the same setup. The request with the additional observed port, caller and username fields removed the targeted session. The other physical port retained its original session and IPv4 and IPv6 traffic. A separate run had already observed an ACK while both sessions stayed active with the shorter request.

Use the exact fields from this NAS session. Keep the controller and NAS registration isolated from existing RADIUS services. Preserve independent management and verify the reply, the NAS session and endpoint traffic separately. The [field acceptance record](field-evidence/a06-routeros-2026-12-19.md) gives the observed results, traffic counts and restoration checks.

## Offline record checks

Use [the checker](../tools/routeros_pilot.py) for a single wired run with one NAS, two devices, one transport and one NAS address family. Repeat for each transport and family. See [creating the template](getting-started.md#check-a-wired-routeros-pilot-record). The program reads up to 65,536 bytes of UTF-8 JSON on stdin and prints a summary. It never reads the service database, contacts a router or executes a disconnect.

**Keep original evidence private.** Replace port, grant and session identifiers with positive integers from 1 through 65535, assigned only within this run. A and B must use distinct values in each category. Keep the mapping with the private observations. Never copy addresses, raw `Class` values, session IDs, names, secrets or packet captures into this record. Use `null` for an unobserved field. Unknown keys, duplicate keys and invalid types are errors.

| Field | Observation to enter |
| --- | --- |
| `format`, `source` | Use format `1`. Use `synthetic` for every simulation. Reserve `hardware` for physical observations. |
| `commit`, `observed_at`, `routeros` | Tested build's 40 lowercase hexadecimal Git commit, UTC time such as `2026-01-02T03:04:05Z`, numeric RouterOS version such as `7.16.2`. |
| `transport`, `nas_family` | `udp` or `radsec` and the number `4` or `6` for the NAS link. Record application traffic independently. |
| `devices.A`, `devices.B` | Use the `port`, `grant` and `session` aliases above. Record the initial Access-Accept in `accepted`, returned VLAN in `vlan` and independently observed port VLAN in `installed_vlan`. Expect 10 for A and 20 for B. |
| `ipv4`, `ipv6` under each device | Before revocation set `allowed` to whether the authorized resource was reached and `cross` to whether any prohibited request reached its destination. Set `held_before` from verified delivery on the flow kept open across revocation. After enforcement record delivery on that same flow in `held` and on a new connection in `fresh`. Use `true` for observed delivery and `false` for verified blocking. A single timeout is insufficient. |
| `revocation` | Record the durable change in `committed`. Check the target binding independently before control in `owner_confirmed`. Record `reply` as `ack`, `nak` or `timeout` for a verified exchange or observed timeout. Leave it null if no exchange occurred. Record independent NAS state in `removed_a` and `retained_b`. |
| `revocation.target`, `revocation.survivor` | Independently record the observed `port`, `grant` and `session` aliases for the selected target immediately before control and the surviving session before reauthentication. Compare with the original A and B respectively. Never copy expected values into missing observations. |
| `initial_trace`, `reauth_trace` under each device | Assign aliases 1–65535 to the initial and post-revocation terminal AuthTrace records. Use one mapping across both devices and phases. Reuse the alias for the same record. Four distinct traces are required. Never enter raw IDs. |
| `full_eap`, `reauthenticated` under each device | Set `full_eap` to `true` for a full post-action EAP-TLS exchange or `false` for a cached or resumed result. In `reauthenticated` record the endpoint result independently. Expect `false` for A and `true` for B. Leave unobserved results null. |
| `reauth_decision` under each device | Match the server decision to the device and attempt. Expect `reject_revoked` for A and `accept` for B. Use `reject_other` for any other confirmed denial. Use `timeout` if no decision was observed before the deadline and leave the missing trace null. |

The [revocation command](m3.md#revoke-one-device) queues work. The separate [operator UDP](m3.md#send-one-udp-disconnect) and [RadSec](m3.md#send-one-radsec-disconnect) commands require explicit configuration and a fresh management observation. Verify RouterOS support for the actual service. Preserve pre-existing flows for the traffic measurements before starting full reauthentication.

The `families` entries summarize traffic alone. A05 and A09 check the initial decision, VLAN, bindings and both families. A11 also checks the commit, owner, NAS removal, B's continuity, both sets of post-action probes and reauthentication. A06 additionally checks the control reply. A timeout leaves the acknowledgment unknown. A NAK fails that check. Neither determines whether the endpoints still have access.

Format 1 records from earlier checkers remain readable. Missing `target`, `survivor`, `held_before` or reauthentication observations leave A06 and A11 unknown. An authentication timeout leaves the decision missing even with a Disconnect ACK. Trace reuse, a cached result or a different denial is a failure. A05 and A09 do not require the additional trace fields. An observed failure to carry traffic before revocation fails the continuity test. It cannot demonstrate a successful disconnect. If the original flow could not be tracked, leave `held` null. Older checkers reject the added fields.

Missing required observations make the affected result `unknown`. Always inspect `failures` even then. A known violation takes precedence in the exit code. A consistent hardware report yields `review_required`, never automatic admission. The tool cannot authenticate the source or establish that alias assignments are correct. Review original observations privately. [Synthetic cases](../tests/routeros_pilot.py) exercise the checker without satisfying any physical acceptance requirement.


## Pilot record

Record commit, timestamp, anonymized device aliases, NAS state and endpoint observations for each run. Treat blank fields as unknown.

| Step | Passing result | Evidence |
| --- | --- | --- |
| Enrollment | Registration succeeds without protected access. Expired invitation fails. | Pending |
| A12 TLS policy | Compare classical and hybrid runs, including fragment loss and retries. Stage a policy change during RadSec reuse. Restart to close the old stream and verify the new policy on a fresh handshake. Record per-peer results. | [RB4011 `7.25.3` + OpenSSL `3.5.10` `TLS1.3/X25519MLKEM768`](field-evidence/a05-a06-a09-a11-a12-routeros-2026-12-22.md) (RadSec hybrid pending) |
| A13 Issuer rotation | Renew A under the new issuer. Verify B remains connected and revoked credentials stay denied after trust rollback. | Pending |
| Two devices | Same anonymous outer identity, different certificates. A enters VLAN 10 and B enters VLAN 20. Verify bridge ports, addresses, allowed resources and isolation. | [RB4011 `7.25.3` dual-device evidence](field-evidence/a05-a06-a09-a11-a12-routeros-2026-12-22.md) |
| Revoke A | Verify the committed revocation and the next full authentication decision. Compare disconnect acknowledgment, NAS sessions and endpoint results. B stays connected. | [RB4011 `7.25.3` dual-device](field-evidence/a05-a06-a09-a11-a12-routeros-2026-12-22.md) and [Disconnect-ACK evidence](field-evidence/a06-a11-routeros-disconnect-ack-2026-12-22.md) |
| Restart | A fails reauthentication and B works. Exercise power loss separately. | Pending |
| Rollback | Restore configuration through independent management. Revoked credentials remain denied. | Pending |

If a device enters the wrong VLAN, the wrong device disconnects or a revoked credential succeeds, isolate affected ports immediately. Verify that revocations have reached the previous system before restoring service.

RouterOS manuals · [Dot1X](https://manual.mikrotik.com/docs/cli-reference/interface/dot1x/server/) · [RADIUS](https://manual.mikrotik.com/docs/authentication-authorization-accounting/radius/) · [WiFi](https://manual.mikrotik.com/docs/cli-reference/interface/wifi/security/)
