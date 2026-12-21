# IPv6 and dual-stack design

The first public release must support IPv4-only, IPv6-only and dual-stack environments. M0 implements UDP listeners and the two address tables. [Loopback tests](../tests/m0.py) cover protocol transport. [M1 Linux CI](m1.md#evidence-and-gaps) passed EAP-TLS over UDP on all three stacks. [M2](m2.md#evidence-and-gaps) passed accounting and RadSec on both loopback families, including a session that switched from IPv4 UDP to IPv6 RadSec. [M3 Linux CI](https://github.com/talkincode/radix/actions/runs/50490200144) passed enrollment, renewal and revocation checks on loopback. [M4](m4.md#evidence-and-gaps) keeps management peer family, NAS family and observed endpoint addresses independent. An IPv4 address query can match a grant issued over IPv6 RadSec. These tests cannot establish external routing, off-host DNS, VLAN isolation, address ownership on hardware or loss of live traffic. A08–A11 remain open.

Test authentication transport and endpoint access independently. A switch can forward EAP over IPv4 while the admitted device reaches services over IPv6. That verifies IPv6 application traffic. RADIUS over IPv6 still needs its own test.

## Release requirements

| Priority | Area | Minimum behavior |
| --- | --- | --- |
| P0 | NAS transport | Authenticate and account over RADIUS/UDP and RadSec on both families. Bind explicit addresses and ports. Check every listener and withhold readiness if any required bind fails. |
| P0 | Dynamic authorization | Test CoA and Disconnect against IPv6 UDP targets and RadSec connection reuse where supported. Select targets by confirmed NAS and grant. Never infer a control endpoint from a client IP. |
| P0 | Enrollment and administration | Without an IPv4 route, verify DNS, HTTPS, certificate names, invitations, enrollment, renewal, management and audit queries. Bracket literals with ports, e.g. `[2001:db8::10]:8443`. |
| P0 | Policy and isolation | Match both families and CIDR prefixes. Distinguish NAS and endpoint addresses. Missing required observations must never relax policy. Enforce VLAN and access boundaries in both families. |
| P0 | Accounting and AuthTrace | Parse `NAS-IPv6-Address`. Record reported `Framed-IPv6-Address` and `Framed-IPv6-Prefix` values. Support multi-address and prefix queries, role-based display and redaction. Mark missing values unknown. |
| P1 | Pools and prefix delegation | Test pools, DHCPv6-PD and vendor attributes separately when needed. The access network provides RA, SLAAC or DHCPv6 for the first 802.1X pilot. |

[RFC 3580 `3.30](https://www.rfc-editor.org/rfc/rfc3580.html#section-3.30) distinguishes port access from address assignment. Some prefix attributes appear under PPP in the [RouterOS RADIUS manual](https://manual.mikrotik.com/docs/authentication-authorization-accounting/radius/). Verify wired Dot1X support separately.

## M0 data model

- Use Rust `IpAddr` for hosts and `SocketAddr` for transport endpoints. Represent CIDR by a network address and a length of 0–32 for IPv4 or 0–128 for IPv6. Equivalent IPv6 spellings must match. Link-local communication requires an explicit interface scope. M0 excludes IPv6 link-local endpoints.
- Bind identity to the person, device and verified certificate. Correlate authorization by `grant_id` and locate active sessions by `(nas_id, acct_session_id)`. Verify the grant before updates, Stop or disconnect. IPs may change, be reused or remain unknown.
- One NAS may have multiple endpoints. Check the UDP source and packet integrity. RadSec must verify the peer certificate. Packet attributes alone cannot establish transport identity.

[Migration 002](../crates/radix-store/migrations/002_network.sql) removes `nas_devices.address`. Preserve NAS IDs, sessions and revocations. Convert and validate each old address, rolling back on ambiguity or invalid input. Never authorize independently from both legacy and new sources.

| Table | Invariants |
| --- | --- |
| `nas_endpoints` | Each row references a NAS. Distinguish packet sources from control targets. Record family, normalized address, transport, scope, applicable port and enabled state. Reject ambiguous sources in the same context. |
| `session_addresses` | Each grant can have zero or more addresses or prefixes. Record family, address, prefix length, source, first and last observation and expiry. Temporary addresses may overlap. Expiry must neither close a session nor transfer authorization to a new user of an address. |

## Isolated loopback

[The single-stack runner](../tests/isolated-loopback.sh) creates two temporary Linux network namespaces on a disposable CI host. It checks that the new namespace differs from the host and has just one interface. It brings up loopback and removes the other address family’s host addresses inside that namespace. It drops privileges before launching [the tests](../tests/single_stack.py). A missing route to the other loopback is a prerequisite. Test setup fails if fallback is available.

HTTPS enrollment, renewal and management use a [single-name DNS fixture](../tests/lab_dns.py) on a temporary UDP loopback port. The clients request only A on IPv4 and only AAAA on IPv6. Missing data and a wrong-family response each fail after one query. Restoring the record allows the tests to connect to the returned address and verify `radix.test`. The fixture bypasses the host resolver and leaves its configuration unchanged. Pipe mode tests only the DNS frames.

[Linux CI](https://github.com/talkincode/radix/actions/runs/50493838038/job/155802155429) verified enrollment and management with UDP DNS in each namespace. Before and after the suites, the IPv4-only run reported `EADDRNOTAVAIL` for the IPv6 probe. The IPv6-only run reported `ENETUNREACH` for the IPv4 probe.

EAP and accounting over UDP and RadSec use explicit loopback addresses. The [revocation exercise](m3.md#synthetic-disconnect-evidence) checks paired UDP frames and reuses a separate synthetic RadSec connection for reverse Disconnect requests. The driver receives evidence over stdio. [Linux CI](https://github.com/talkincode/radix/actions/runs/50494779056) passed paired UDP verification. The [Linux hybrid job](https://github.com/talkincode/radix/actions/runs/50497308918/job/155812715050) passed synthetic RadSec control over loopback TCP on both families.

The [operator UDP command](m3.md#send-one-udp-disconnect) uses a concrete source and a registered NAS address in the same family. [CLI E2E](../tests/udp_disconnect.py) checks an actual UDP socket on IPv4 and again on IPv6. The [single-stack runner](../tests/single_stack.py) also verifies route isolation before and after the operator restart and reassignment test. Pipe mode skips the operator command. The RB4011 [field run](evidence.md) used IPv4 for NAS control and measured endpoint traffic on both families.

The [session restore exercise](m5.md#restore-after-session-reuse) runs inside each isolated loopback namespace. The NAS transport stays on the selected family. The synthetic accounting data includes hosts of both families. Three distinct Interims must identify three separate B grants after restoration. Repeat with [both Start records committed before the corresponding commands finish](m3.md#udp-session-reuse-before-the-reply). Check each slot after timeout, ACK and late accounting. These lookups give no A09 isolation or A11 connectivity evidence.

Repeat the [queued request test](m3.md#udp-session-reuse-before-nas-processing) on each isolated stack. Observe one withheld and one matching NAK. The synthetic peer must keep all three B bindings after the delayed Starts, service recovery and late reports from A.

The [operator RadSec command](m3.md#send-one-radsec-disconnect) uses the pinned TLS stream that committed the accounting binding. [CLI E2E](../tests/radsec_disconnect.py) covers IPv4 and IPv6 TCP loopback and checks that other streams cannot receive the request or supply its reply. The [single-stack runner](../tests/single_stack.py) rechecks isolation around a clean RadSec restart with two new TLS streams. It also runs the [interrupted command](m3.md#interrupted-radsec-command) on each isolated stack. Check both synthetic IPv4 and IPv6 address records after reassignment independently of the single transport family. These records do not measure endpoint traffic. Field verification still requires a physical IPv6 NAS and independent traffic observations. HPE documents [RadSec client TLS 1.3 on the Aruba CX 6200](https://arubanetworking.hpe.com/techdocs/AOS-CX/Consolidated_RNs/6200%20Release%20Notes/aos-cx-10-16-xx/enhancements-7.html) and [IPv6 dynamic authorization over TLS](https://arubanetworking.hpe.com/techdocs/AOS-CX/10.18.xxxx/HTML/CLI_6200/radius-dynamic-authorization-commands/radius-dyn-authorization-client-tls-radsec.html). Treat that model as a pilot candidate until a physical trial verifies accounting and Disconnect on one IPv6 TLS stream.

The [three-stream test](m3.md#radsec-session-reuse-before-timeout) repeats on each isolated transport family. Compare redacted results for both synthetic host addresses after B takes the session ID. Verify the late Interim adds no IPv6 address and B’s original stream still answers accounting on the selected family. This supplies no physical dual-stack connectivity evidence.

After [restoring the RadSec database](m3.md#radsec-restore-before-the-next-start), check both host addresses on each loopback transport. The five historical grants include two closed, revoked A grants and three open B grants. This verifies accounting attribution only.

## Isolated system resolver

The [resolver runner](../tests/isolated-resolver.sh) creates separate client and server namespaces connected by a veth pair. Each run has a single address family and no default route. The script isolates resolver files and sockets in a private mount namespace. The unprivileged DNS fixture listens on UDP and TCP port 53 in the server namespace. [Clients](../tests/resolver.py) call `getaddrinfo` for `radix.test.` with the selected family. The peer expects one UDP question per lookup, A for IPv4 or AAAA for IPv6. Only a reply with the truncation bit set should trigger a TCP retry.

The [DNS peer](../tests/resolver.py) sets `TC` on a question-only UDP response. It checks the TCP source, two-byte length and repeated question, allowing a different transaction ID. Client and peer compare UDP and TCP counts after every lookup. Empty and wrong-family TCP answers must block enrollment, renewal, renewal replay, policy changes, rollback, revocation, audit filtering, address search and RadSec reconnect. For each of these nine operations, also return `SERVFAIL` (RCODE 2, zero answers) first on a direct UDP lookup and separately on a TCP retry after truncation. Check the peer’s response separately from the resolver error. The [Linux run](https://github.com/talkincode/radix/actions/runs/50579434721/job/156069059123) returned `EAI_AGAIN` for direct UDP and `EAI_NONAME` on the TCP retry during enrollment. Require `EAI_AGAIN` on UDP and accept either result on TCP. Both paths must leave state unchanged with no further queries on either transport. Restore the matching answer over TCP for each operation. A viewer still cannot change the VLAN. This test covers the isolated system resolver. The browser test uses a separate hostname mapping.

For the same nine operations, [SystemResolver.interrupt](../tests/resolver.py) also tests `NXDOMAIN` (RCODE 3) over UDP and after a TCP retry. Both replies echo the question with no answers. Require `EAI_NONAME`. The empty `NOERROR` test keeps RCODE 0. In a separate TCP fault the peer advertises the full response length and closes before sending the last byte of the requested address. Require a resolver failure (`EAI_AGAIN` or `EAI_NONAME`) and no additional query. The fixture records the cause separately because different failures can produce the same resolver error.

For `REFUSED` (RCODE 5), the peer returns the original question and zero answers over direct UDP and separately after truncation over TCP. Check `DNS REFUSED resolver results` for nine failures per transport. Record `EAI_AGAIN`, `EAI_NONAME` or `EAI_FAIL` separately from the peer response. No operation may proceed on a refusal.

After the DNS faults for each VLAN operation, [exercise](../tests/resolver.py) forces a same-family TCP lookup for every request in [fail_then_retry](../tests/management.py). Reject a viewer’s rollback. Abort the administrator’s audit insert and require HTTP 503 with unchanged policy, history, audit, devices and revocations. An identical retry commits one audit row. Replaying that revision returns HTTP 409. Verify VLAN 30 at version 2 and VLAN 10 at version 3 through viewer reads.

Each operation now encounters six direct UDP failures and six failures after the UDP truncation flag. Check the state snapshot after every failure. Compare the client and peer query counts after every lookup. Only a complete matching answer may allow the next connection. The lab uses a single nameserver and zero TTLs. It does not test negative caching in an external recursive resolver.

With `--browser`, the runner uses the same isolated IPv4 and IPv6 links for [direct Chrome connections](../tests/browser_mtls.py). Chrome maps only `radix.test` to the peer and uses the lab server CA without a TLS relay. Fresh profiles with and without the operator key exercise certificate selection separately from operator permissions. This mode supplies no DNS evidence. Omit the flag for system resolver checks.

For enrollment, renewal, VLAN change, rollback and console revocation, inject an empty answer, a wrong-family answer and silence. During silence the peer validates and counts the question but sends no reply. With one attempt and a two-second timeout, glibc must return `EAI_AGAIN`. Each failure must leave issuance, policy or revocation state, including audit rows, unchanged. With the record restored, clients verify the HTTPS server name, enroll, renew, change a VLAN and roll it back. The console client submits the same pending confirmation after DNS recovery. Check both of A’s credentials and their outbox rows, reject replay with HTTP 409 and read B’s unchanged policy as a viewer. The two namespaces share a test directory for setup and inspection. The [Linux hybrid job](https://github.com/talkincode/radix/actions/runs/50497308918/job/155812715050) recorded 19 queries per family before timeout and rollback fault injection. Run the [resolver script](getting-started.md#verify-each-stack-without-fallback) for the expanded checks. The [A08 field record](field-evidence/a08-ipv6-2026-12-19.md) covers routed DNS, management and enrollment HTTPS, and physical IPv6 UDP Disconnect. Physical IPv6 RadSec and off-host browser access remain open. A09 and A11 require physical endpoint tests on both families.

[Session history after DNS recovery](../tests/resolver.py) uses the same isolated link for the synthetic NAS and HTTPS client. HTTPS and RadSec use DNS. RADIUS/UDP uses the configured peer address and the selected source address. EAP-TLS requires hybrid TLS 1.3. A authenticates with its renewed credential on VLAN 10 at policy revision 3. Revocation changes its historical status while the accounting binding stays open. Both A credentials must then fail full authentication. B receives VLAN 20 and reuses the NAS session ID and first address. Late Start, Interim and Stop events for A must leave B’s binding and address intact. After DNS faults, viewer and admin searches must return B followed by A for the shared host and prefix, and only A for its second host. The test checks authorization and accounting separately from endpoint traffic.

In `radsec_history`, the synthetic NAS checks the service name while Radix checks the NAS certificate pin. A fresh stream must reject both revoked credentials and accept B on VLAN 20. Report a separate B session with an IPv6 endpoint address over IPv4 RadSec and an IPv4 address over IPv6 RadSec. Neither address creates a route. Check the NAS family, both TLS layers and the open grant through management HTTPS. After closing the RadSec connection, force ten failed lookups before sending Stop on a newly authenticated stream. The original UDP binding must remain open. This exercises accounting recovery only. It does not transfer Disconnect eligibility to a replacement stream.

In [radsec_outage](m3.md#reverse-radsec-during-dns-loss), the system resolver must return `EAI_AGAIN` on each of two fresh connection attempts. The fixture counts one question per attempt and keeps DNS silent in between. Require both the NAS transport and EAP to use hybrid TLS 1.3. Compare the three audit rows for the same synthetic host address before revocation, after DNS recovery and after A’s Stop. This covers reverse control on an established stream separately from reconnect and UDP session reuse.

For [two concurrent streams](m3.md#radsec-replies-after-a-change-of-owner), require a second pair of failed lookups around both ownership changes. Before and after that outage, check same-family TCP DNS retries for the second stream and for HTTPS respectively.

A [third DNS outage](m3.md#radsec-timeout-while-dns-is-silent) brackets a reverse request timeout and a restart with the same trust configuration. Require one failed lookup before the command and one after the restart. Resolve the new pinned stream through a same-family TCP retry and verify that neither a stale observation nor an Interim can transfer control.

During [session reuse](m3.md#offline-history-after-session-reuse), bracket the late accounting reports with two more unanswered lookups. Recover HTTPS with a truncated UDP response and one TCP query on the same family. Count 23 resolver timeouts per isolated link across the nine interrupted operations and seven paired outage probes.

In [udp_outage](m3.md#udp-disconnect-across-a-single-stack-link), check one failed HTTPS lookup before UDP control and one after session reassignment, late reports and fresh EAP-TLS decisions. Between those probes the same MCP reader must see B’s original accounting grant in its [pending prefix search](m6.md#pending-searches-during-session-reuse). The server binds its own link address and sends to the registered synthetic NAS on UDP 3799. Check the sender and authenticated request on the opposite end of the link. Resolve HTTPS again over the same family using a truncated UDP answer and one TCP retry. The CLI uses literal endpoints during this outage.

In `rotate_issuer`, keep the DNS peer and original database across the first seven server starts. The [eighth start](m5.md#boot-a-verified-copy-without-dns) uses a verified copy during another DNS outage. Enroll A under the first CA, switch signers while trusting both device CAs, then restart with the second signer to repeat the renewal. The retry must return identical DER with only two issuance receipts. Compare issuer fingerprints, owner and prior certificate reference. After console revocation and session reuse, restart with the first CA removed and once more with it restored. A’s first credential must change from `reject_untrusted` to `reject_revoked`. The replacement stays revoked. Verify B’s VLAN 20, UDP binding and address history after both restarts. This test uses a shared lab directory and does not exercise field trust distribution.

In [retry_issuance](../tests/resolver.py), restore same-family DNS over TCP after the failed lookups. Abort the receipt insert during initial enrollment and again during renewal under the second signer. Each HTTP 503 must return no certificate. Verify unchanged invitations, receipts, certificates, fingerprints and audit rows. Retry with the original inputs and require one new receipt. Compare the exact DER and database snapshot on immediate enrollment replay and after restarting for renewal replay.

The [two-link recovery test](m5.md#separate-management-link) also exercises enrollment and management without fallback. It uses explicit addresses to isolate link recovery from DNS.

## Restart during a DNS outage

Run the [isolated resolver lab](getting-started.md#verify-each-stack-without-fallback). In [restart_offline](../tests/resolver.py), prepare a revocation for synthetic B after B takes over A’s session ID. Keep the DNS peer silent across the restart that retires the first issuer. Submitting the review on either side of the restart must produce one unanswered question and `EAI_AGAIN` each time. Neither submission reaches HTTPS.

Before restoring DNS, send new Start, Interim and Stop reports for A over the configured UDP link. Check B’s exact grant and address after every report. Repeat full EAP-TLS for both A credentials and B. The local MCP viewer must see B then A at the shared host and prefix, and only A at its rotated host. Deny the administrator over MCP and check the SQLite data version before and after the searches.

During the same outage, [rotate the MCP viewer](m6.md#viewer-rotation-during-dns-loss) before completing a prefix query. Deny the retired token on both the live and restored copies. Compare the replacement viewer’s history with HTTPS after DNS recovery and again after issuer trust rollback. The new viewer must still see B on VLAN 20.

Restore DNS with a truncated reply and a same-family TCP retry. The old session must receive HTTP 403. After sign-in, the old confirmation must receive HTTP 409. Obtain a new review and sign out without applying it. Compare devices, audit, revocations, outbox and accounting bindings with the original snapshot. Compare HTTPS history with the MCP results, allowing only the extra `nas_id` field. This lab measures no endpoint traffic.

### Console recovery after DNS failure

In [console_revocation](../tests/resolver.py), make a truncated lookup return an address of the other family over TCP. The first confirmation must still work when the correct record returns. Abort the second insert into the revocation outbox and require HTTP 503. Check that neither credential, the device, the audit log nor either accounting table changed. Retrying that consumed confirmation must return HTTP 409. Obtain a distinct review and repeat the DNS fault sequence before the successful commit. Check the two certificate entries, one device disablement and B’s unchanged status on each isolated link.

## Isolated virtual VLANs

Run the [bridge exercise](getting-started.md#test-virtual-vlans) on a disposable Linux runner. The [shell](../tests/isolated-vlans.sh) creates a VLAN-filtering bridge without a default VLAN or external uplink. A, B and two resources have separate network namespaces. They share one documentation subnet per family and use permanent neighbor entries, so a failed neighbor lookup cannot stand in for isolation. The [simulated NAS](../tests/vlan_lab.py) authenticates A over IPv6 UDP and B over IPv4 UDP. It checks the signed VLAN attributes and the installed bridge membership. Each endpoint tests IPv4 and IPv6 independently of its NAS transport.

| Phase | A to resource 10 | B to resource 20 | Cross-VLAN access |
| --- | --- | --- | --- |
| No access VLANs | Blocked | Blocked | Blocked |
| A on VLAN 10, B on VLAN 20 | Existing and new TCP succeed, UDP arrives | Existing and new TCP succeed, UDP arrives | Blocked |
| A adds a second IPv6 address | Hold TCP on both IPv6 addresses and send fresh probes from the new address | Both families still succeed | Blocked |
| A revoked, CLI timed out waiting for UDP reply and Radix stopped | Both families still succeed | Both families still succeed | Blocked |
| Radix restarted, both A credentials denied, current NAK received (`nak`) | All three still succeed | All three still succeed | Blocked |
| Current ACK received, A still present on the synthetic NAS (`ack_only`) | All three still succeed | All three still succeed | Blocked |
| A removed from the NAS inventory only (`revoked`) | All three still succeed | All three still succeed | Blocked |
| Test harness removes A from VLAN 10 | No data on existing TCP, no new connections or UDP delivery | All three still succeed | Blocked |
| Stop rolls back and Radix stops again (`stop_failed`) | All three held flows, new connections and UDP stay blocked | Existing and new TCP succeed, UDP arrives | Blocked |
| B reuses A’s session ID and late reports arrive | Held TCP stays blocked. New probes from the original IPv6 address and IPv4 still fail | All three still succeed | Blocked |
| Service offline after B’s second session ends (`restore_pending`) | All held flows blocked. No fresh IPv4 or rotated IPv6 access | Original and new TCP succeed, UDP arrives | Blocked |
| Verified copy running after Stop retry (`restored`) | All held flows blocked. No fresh IPv4 or original IPv6 access | Original and new TCP succeed, UDP arrives | Blocked |

The `offline` phase runs between killing the test server and launching its replacement. The [operator CLI](m3.md#virtual-traffic-after-a-udp-ack) rejects the old observation and cannot use the delayed NAK to settle a fresh request. The peer answers on IPv6 loopback. Each of `nak`, `ack_only` and `revoked` requires five TCP replies for A, four for B and two fresh UDP deliveries per device across both families. After A leaves the inventory, a fresh observation must suppress dispatch even before accounting closes. The `removed` phase exercises A’s rotated IPv6 address for new connections and datagrams. After a separate Stop, the simulated NAS assigns B a second binding with A’s old session ID. B stays on virtual port `b0`. A late Start, Interim and Stop must leave both B grants open. The `late` phase repeats the checks with A’s original IPv6 address explicitly bound.

During [backup recovery](m5.md#restore-with-live-virtual-traffic), compare the held connections with the same admission and rotation receipts in both additional phases. Require zero TCP and UDP receipts from A and four TCP and two fresh UDP receipts from B in each phase. These dual-stack probes supply no A08 single-stack evidence.

The [probes](../tests/vlan_probes.py) compare random challenges with resource-side receipts and verify that both TCP listeners remain active. For each permitted TCP pair the held connection must retain its source address and port from admission, while the fresh connection must have a different source tuple. They try each prohibited new connection twice. Separate UDP datagrams check for one-way delivery even if replies cannot get through. Missing evidence from either family invalidates the run. Full reauthentication and a matching accounting Stop are checked independently. Only the harness changes bridge membership. Physical admission, NAS enforcement and hardware traffic remain unknown.

For A10 the runner keeps the original IPv6 address assigned with zero preferred lifetime and adds a second IPv6 address. The NAS reports the second address in an Interim-Update. An injected storage failure must leave the session intact. Retrying and receiving a late report for the original address must yield one grant for both addresses. Both history searches must show the same revoked and closed grant after Stop. The target is selected by device and verified session ownership throughout.

### Bidirectional UDP

The [fixed-port probes](../tests/vlan_probes.py) run alongside the fresh UDP probes. Count their receipts separately. All four workers bind UDP 18081 in their own namespaces before the first send and keep the sockets open through restore. A adds another socket for the rotated IPv6 address. Each client sends to both resources. Both resources independently send to every client address, including the deprecated address. A blocked request must never prevent the reverse test from running.

For each phase, compare source and destination addresses, ports and independent 16-byte challenges. Reject missing sends, repeated challenges, missing or extra receipts, cross-VLAN traffic and late delivery. Require both address families even if the totals match.

| Phase | A receives | B receives | R10 receives | R20 receives |
| --- | ---: | ---: | ---: | ---: |
| `isolated` | 0 | 0 | 0 | 0 |
| `admitted` | 2 | 2 | 2 | 2 |
| `rotated` through `revoked` | 3 | 2 | 3 | 2 |
| `removed` through `restored` | 0 | 2 | 0 | 2 |

### Traffic after a failed accounting Stop

Run `bash tests/isolated-vlans.sh target/debug/radix-server` with the [virtual VLAN prerequisites](getting-started.md#test-virtual-vlans). In [check_tcp](../tests/vlan_probes.py), identify the original IPv4 and IPv6 connections by their source addresses and ports at the resource during `admitted`. Record A’s second held IPv6 connection during `rotated`. A fresh connection on either address cannot replace a held one. After port removal, require a write and a read timeout on each original socket and the rotated socket. Reject EOF, any reply, a different source tuple or any resource receipt. A read timeout alone cannot detect one-way delivery.

In [exercise](../tests/vlan_lab.py), fail the accounting binding update for A’s Stop after the harness removes A from VLAN 10. Require no reply and no committed change. Kill only the test daemon. During `stop_failed` compare the held sockets with their baselines. Check new IPv4 and IPv6 connections and UDP independently. B must keep both original connections and retain access only to resource 20.

Restart from the same database. Check that A remains revoked with accounting open in CLI and MCP history. Deny viewer dispatch and suppress the administrator’s request after an empty inventory observation. Resend the identical signed Stop and verify that only A closes. Verify both B bindings after session reuse and repeat the probes in `late`. These are observations on an isolated Linux bridge. Hardware enforcement remains unknown.

## Evidence

Follow [A08–A11](roadmap.md#acceptance-scenarios) and the [hardware pilot](routeros.md). Record NAS transport family, application family, service, device, version, redacted grant reference and probe results for each test.

Use the [A08 pilot runbook](a08-pilot.md) for the IPv6-only field procedure, rollback and evidence collection.

In a [wired pilot record](routeros.md#offline-record-checks), `nas_family` describes the NAS link. Enter the two application families independently for each device. Keep unused or unobserved fields null in a single-stack rehearsal. Dual-stack results remain unknown without both sets of required observations. Investigate any reported failure even when the other family is unknown.

- Run each single-stack configuration. On dual stack, explicitly force both families. Automatic route selection proves only the path it chose.
- During [temporary address rotation](https://www.rfc-editor.org/rfc/rfc8981.html), late reports about an old address must never overwrite a newer session. Compare the [session tests](../tests/m2.py) with the actual NAS session.
- Before revocation verify A and B can reach their authorized resources over both families. After commit, require A to fail full reauthentication. Independently check NAS state, existing connections and fresh requests over both families. B must remain usable.
- Any forbidden access on either family fails isolation or enforcement. Mark missing observations unknown. An acknowledgment or a single timeout cannot establish loss of traffic.

See also [RFC 3162](https://www.rfc-editor.org/rfc/rfc3162.html) and [RFC 6911](https://www.rfc-editor.org/rfc/rfc6911.html).
