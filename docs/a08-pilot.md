# A08 IPv6-only acceptance runbook

Use this procedure to prepare a two-device pilot and complete [A08](roadmap.md#acceptance-scenarios) when a compatible physical NAS is available. Keep one [evidence record](a08-evidence-template.md) per configuration and transport. The [field record](field-evidence/a08-ipv6-2026-12-19.md) covers physical IPv6 UDP and HTTPS, synthetic reverse RadSec, and the physical RadSec handshake failure on RB4011. Hardware RadSec admission, accounting and Disconnect remain open.

## Rehearse before the hardware run

Run the existing suites on a disposable Linux runner with [the single-stack lab prerequisites](getting-started.md#verify-each-stack-without-fallback). Use temporary credentials and an empty test database. The separate management rehearsal uses private network, mount and PID namespaces and drops privileges for Radix and the clients. Use Python linked to OpenSSL 3.5 or later for the hybrid checks. Record the build, platform, commands and results in the synthetic portion of the evidence.

```sh
cargo build --locked --bin radix-server
bash tests/isolated-recovery.sh target/debug/radix-server
python3 tests/enrollment.py target/debug/radix-server
python3 tests/m3.py target/debug/radix-server
python3 tests/tls_approval.py target/debug/radix-server --require-hybrid
python3 tests/udp_disconnect.py target/debug/radix-server
python3 tests/radsec_disconnect.py target/debug/radix-server --family 6
```

- The [independent management exercise](m5.md#separate-management-link) drops enrollment and restarts Radix. Management remains reachable, a viewer and a caller without a client certificate cannot roll back policy, and an administrator restores B's VLAN. Restoring enrollment preserves A's revocation and refuses invitation replay.
- The [issuer exercises](enrollment.md#recovery-and-trust-changes) cover renewal under a replacement signer, equal serials under distinct issuers, retirement of old trust and recovery from a failed trust change. After trust rollback, verify that A stays revoked and B authenticates. Record any unmet prerequisites or unobserved checks as gaps.

## Establish a physical baseline

1. Confirm the NAS model, firmware and wired service can negotiate with the [Radix RadSec TLS policy](deployment.md#optional-radsec-transport) over IPv6 and accept Disconnect on the authenticated connection. Consult the [pilot candidate notes](ipv6.md#isolated-loopback) and the vendor's documentation. Close a compatibility gap only after observing the behavior on the physical NAS.
2. Reserve two authorized disposable endpoints A and B and two isolated access ports. Give A and B distinct device certificates, grants and access VLANs. Label the authorized resources and traffic observers for each VLAN. Record the port and VLAN map and separate the pilot uplink from existing access and production links.
3. Use independent management paths for the NAS and the Radix host. Verify an authenticated read of each before changing a pilot port. Preserve an approved management session and monitor reachability and link state on the production application server throughout the run. Keep existing production ports and the RB4011 outside the change scope.
4. Save the working port and VLAN settings, Radix configuration, trust files and TLS approval revision. Keep a change list with the inverse of every planned operation. Follow the [lab recovery procedure](m5.md#recovery-procedure-for-a-lab) if a consistent database backup is needed. Retain a trusted independent record of active revocations and operator roles outside the trial database.

## Prove the IPv6-only paths

1. Record addresses, routes and capable listeners on the client, NAS path and Radix services. Verify the absence of IPv4 fallback on the pilot paths and force IPv6 for each traffic probe. Preserve the independent management path. Record the NAS transport family, enrollment and management family and endpoint traffic family separately.
2. Use the IPv6 resolver and confirm the service name resolves to the intended IPv6 listener. Verify the HTTPS name and trust, enroll A and B from outside the protected access VLANs, renew a test credential and exercise a management read and audit query. Verify a viewer can read and cannot write, then use an administrator to change and roll back a test VLAN policy. An expired invitation or incorrect trust should fail. Follow the [HTTPS deployment procedure](deployment.md#enroll-and-renew-a-device) and [resolver exercise](ipv6.md#isolated-system-resolver).
3. Run one transport at a time and record it explicitly. Use the [IPv6 UDP profile](m3.md#send-one-udp-disconnect) for a UDP run. For the RadSec run, use explicit IPv6 RadSec listeners and verify that Radix reports no UDP authentication or accounting listeners. Keep mutual TLS, NAS pinning, server identity verification and Extended Master Secret for TLS 1.2. Record the actual outer RadSec TLS version and group separately from the device EAP-TLS result. If the NAS cannot complete the handshake under the approved policy, record the failure and leave the dependent rows unrun. Restore the baseline.

## Verify authentication, accounting and removal

1. Authenticate A and B in full EAP-TLS exchanges. Match each authorization to its grant. Independently verify the installed port and VLAN, allowed IPv6 traffic and prohibited cross-VLAN traffic. Keep a TCP connection open for each device and check that the destination can also observe fresh TCP and UDP traffic.
2. Verify that `Class` returned in each acceptance matches the observed Accounting Start and binding. Check the NAS identifier, exact accounting session, port and grant privately. Compare an Interim-Update if the NAS sends one. For RadSec, confirm A's Start committed on the still-active authenticated connection that will carry the reverse request. A replacement connection requires a new eligible binding before a send.
3. Revoke A only with the authorized [local administrator command](m3.md#revoke-one-device). Record the commit separately. Start [one Disconnect](m3.md#send-one-radsec-disconnect) for RadSec or [the UDP equivalent](m3.md#send-one-udp-disconnect). When the controller requests an observation, refresh the exact NAS, grant, session and port through the authenticated management path and provide any required accounting selectors. Send only while the ownership observations agree. Record `ACK`, `NAK`, or the observed absence of a valid reply. After a lost or ambiguous reply, inspect current NAS and endpoint state and recheck ownership before authorizing another attempt.
4. Record NAS removal of A and retention of B, a matching Accounting Stop, and whether each endpoint's held TCP, fresh TCP and UDP reaches its destination. Use destination-side evidence alongside the client probes. Verify A fails a new full EAP-TLS exchange and B succeeds afterward. An ACK establishes the protocol response. Independent NAS and traffic observations establish whether the session and access ended. A missing required observation stays `Unknown`. Keep CoA and Disconnect outcomes separate.

If the wrong port changes, a revoked credential succeeds or an unaffected link loses access, stop the exercise and isolate the affected pilot access ports through independent management. Keep the production path available while investigating.

## Rollback and readback

1. Stop further admissions and dynamic authorization for the trial. Preserve the relevant observations privately. End test sessions through the isolated pilot paths while retaining the committed revocations in the current database. Treat a missing Stop as unknown and verify the NAS state separately.
2. Restore the baseline NAS port mode, VLAN, AAA and routing settings through independent management. Remove temporary registrations, trust anchors and pins, ACLs, VLAN or bridge objects, routes and listeners only if they were created by this run. Remove the temporary CA and test credentials from the enrolled endpoints and test services. Leave baseline objects in place.
3. Restore Radix configuration and trust files against the current database. If an issuer changed, restore the last valid trust bundle and the signer certificate and key together. If TLS approval is enabled, review and approve the restored files at the current revision and restart. Verify a previously revoked credential still fails and an authorized test credential still works before reopening access. For a backup restore, verify the independent revocation, operator and policy records first. Keep admission closed if freshness is uncertain. [Trust rollback](enrollment.md#recovery-and-trust-changes) · [TLS approvals](deployment.md#approve-tls-changes)
4. Stop the test processes. Confirm the RadSec control socket is gone. Before removing a stale socket after an unclean exit, verify the prior daemon has stopped. Remove private disposable fixtures, namespaces and routes created by the trial. Compare NAS configuration and port state with the original inventory. Recheck independent NAS access. Confirm reachability and link state on the production application server. Record every restoration check and any deferred cleanup in the evidence.

Use the [offline pilot checker](routeros.md#offline-record-checks) to validate sanitized inputs and use direct observations for physical outcomes. In this IPv6-only run, keep IPv4 observations unfilled and leave the separate dual-stack A09 and A11 verdicts open. [Evidence template](a08-evidence-template.md)
