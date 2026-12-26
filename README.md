# Radix

[简体中文](README.zh-CN.md) · [Getting started](docs/getting-started.md) · [Roadmap](docs/roadmap.md)

**Self-hosted network access control, built in Rust.** Radix aims to let network administrators enroll a device, grant it access to a VLAN through 802.1X, and revoke that access without interrupting other devices. The first hardware target is a wired MikroTik RouterOS v7 network.

> **Isolated labs only.** The default configuration rejects authentication. With explicit EAP-TLS configuration and a registered test certificate, Radix can issue an `Access-Accept`. RouterOS VLAN enforcement and endpoint connectivity remain unverified. Keep production ports on your existing service.

## What you can try today

- Run RADIUS/UDP, opt in to RadSec or use both over IPv4, IPv6 or dual stack. Register multiple UDP sources or pin a client certificate per network access server (NAS).
- Verify packet integrity, replay a cached response on retransmission and inspect redacted decisions in SQLite.
- [Test certificate authentication](docs/getting-started.md#test-eap-tls) with TLS 1.2, TLS 1.3 and optional hybrid key exchange. Compare two clients sharing an anonymous outer identity.
- Return a policy VLAN and an opaque grant reference in `Class`. Follow the session through accounting Start, Interim-Update and Stop when the NAS echoes that reference.
- [Enroll and renew a device](docs/deployment.md#enroll-and-renew-a-device) using an administrator-approved signing request over HTTPS. The [single-stack lab](docs/getting-started.md#verify-each-stack-without-fallback) tests renewal under a replacement CA, retry after restart and revocation after trust rollback.
- [Review and approve TLS changes](docs/deployment.md#approve-tls-changes) locally. On managed databases, a restart requires an exact match with the latest approved modes, trust anchors, server chains, signer and NAS pins.
- [Revoke one device locally](docs/deployment.md#revoke-one-device). Radix denies new authentication with its certificates, including after restart. Existing NAS sessions may stay connected.
- [Check Disconnect replies](docs/m3.md#synthetic-disconnect-evidence) with synthetic UDP and RadSec peers on loopback, including duplicate requests and a crash after peer removal. Compare the recovered audit history with the peer’s inventory. Test [UDP session reuse](docs/m3.md#operator-restart-and-session-reuse) and [RadSec restart](docs/m3.md#radsec-restart-and-session-reuse) against a synthetic NAS on each isolated stack. [Test system DNS without fallback](docs/ipv6.md#isolated-system-resolver) across two Linux network namespaces. Verify that DNS failures block console revocation. After recovery, check both A credentials and follow B’s reuse of the session ID and address through the audit API. Reconnect the synthetic RadSec peer through DNS and verify that stopping its accounting session leaves B’s UDP session open.
- [Rehearse a RadSec daemon crash](docs/m3.md#interrupted-radsec-command) during a reverse Disconnect. Verify the controller reports an unknown outcome and a fresh NAS observation protects B before accounting catches up.
- [Check accounting without Class](docs/m3.md#accounting-without-class-before-dispatch). Verify which session lost Disconnect eligibility and confirm it after restore.
- [Check a NAS accounting restart](docs/m3.md#nas-accounting-changes-before-dispatch). Verify that Accounting-On and Accounting-Off each block pending UDP and RadSec Disconnects.
- [Test two NAS devices](docs/m3.md#accounting-events-on-two-nas-devices) with identical session IDs and addresses. Only the reporting NAS should lose its pending request.
- [Test RadSec session reuse before timeout](docs/m3.md#radsec-session-reuse-before-timeout). Check both B sessions after a delayed ACK or NAK reaches a different request and the service restarts. Restore a verified copy and check all three B bindings after the second session ID changes hands.
- [Test late UDP replies after restart](docs/m3.md#late-udp-replies-after-restart). Compare the synthetic NAS inventory with both operators’ audit results before and after B reuses A’s session ID. [Check reuse while a reply is pending](docs/m3.md#udp-session-reuse-before-the-reply) and reject backups that swap B’s session bindings.
- [Test queued UDP requests](docs/m3.md#udp-session-reuse-before-nas-processing) when B takes A’s session ID before the synthetic NAS reads the request.
- [Test reverse RadSec during DNS loss](docs/m3.md#reverse-radsec-during-dns-loss) on each isolated stack. Verify A’s control reply and accounting closure separately while B continues reporting on the same connection.
- [Check RadSec replies after session reuse](docs/m3.md#radsec-replies-after-a-change-of-owner). Compare B’s three bindings across DNS loss and restart.
- [Restart after a RadSec timeout](docs/m3.md#radsec-timeout-while-dns-is-silent). Check the offline history and verify that late reports leave both of B’s bindings intact after DNS recovery.
- [Compare offline and recovered diagnostics](docs/m3.md#offline-history-after-session-reuse) when DNS fails again after B reuses A’s session ID.
- [Check UDP Disconnect across a single-stack link](docs/m3.md#udp-disconnect-across-a-single-stack-link). Interrupt DNS, restart Radix and verify that a delayed NAK and a stale observation cannot affect B. Compare a pending MCP search with HTTPS after DNS recovers.
- [Verify DNS over TCP](docs/ipv6.md#isolated-system-resolver) after a truncated UDP answer. Check that enrollment, revocation and RadSec reconnect recover on the original address family. Test `NXDOMAIN`, `SERVFAIL` and `REFUSED` over UDP and TCP, then close a TCP reply one byte early. After DNS recovery, test failures when saving issuance receipts, auditing VLAN changes and queuing the second revocation. Repeat the revocation review before retrying.
- [Restart during a DNS outage](docs/ipv6.md#restart-during-a-dns-outage). Verify that a pending revocation expires with the old console session and compare B’s local MCP history with HTTPS after recovery. [Rotate the viewer](docs/m6.md#viewer-rotation-during-dns-loss) while an MCP query is pending.
- [Test virtual VLANs](docs/getting-started.md#test-virtual-vlans) on a disposable Linux bridge. Check both families after a delayed IPv6 UDP reply, a matching NAK, an ACK with A still present, inventory removal and a separate bridge change. [Probe UDP in both directions](docs/ipv6.md#bidirectional-udp) on the original and rotated addresses.
- [Restore with live virtual traffic](docs/m5.md#restore-with-live-virtual-traffic). Reject stale backups and verify B’s original IPv4 and IPv6 connections after closing only the reused session.
- [Rehearse a failed accounting Stop](docs/ipv6.md#traffic-after-a-failed-accounting-stop). Follow A’s original and rotated IPv6 connections and B’s dual-stack traffic through a second restart.
- [Check wired RouterOS pilot records offline](docs/routeros.md#offline-record-checks) for missing or contradictory VLAN assignments, control targets, surviving sessions, fresh EAP-TLS decisions and dual-stack traffic before and after revocation. Hardware admission requires human review.
- [Disconnect enrollment](docs/m5.md#separate-management-link) while keeping management on a separate virtual link. Verify a policy rollback after a restart and reject a replayed invitation when the link returns.
- [Search redacted grants by IP address or prefix](docs/deployment.md#audit-and-policy-management) locally or over mutual TLS. Check current VLAN and revision by exact device ID over management HTTPS. Administrators can change or roll back a device's VLAN for the next full authentication.
- [Enable the browser console](docs/deployment.md#enable-the-browser-console) to sign in with a password or Passkey, assign individual operator capabilities and page through inventory, session and audit records. Authorized operators can review VLAN changes, create invitations and commit local device revocations.
- [Test Chrome client certificate selection](docs/getting-started.md#test-the-browser-console) on isolated IPv4-only and IPv6-only links with disposable profiles.
- [Rehearse a database upgrade and restore](docs/m5.md) with synthetic credentials, recover through a local operator during an HTTPS outage and test a non-root Linux container on an isolated runner. Check that restored operators retain only their assigned permissions and that pending invitations survive.
- [Check restored NAS and session ownership](docs/m5.md#restore-after-session-reuse). Reject a stale binding even when revocations match and compare the recovered CLI and read-only MCP history.
- [Check NAS accounting events before restore](docs/m5.md#restore-after-nas-accounting-events). Refuse backups that omit a restart event or assign it to the wrong NAS.
- [Verify same-name devices after restore](docs/m5.md#device-profiles-after-restore). Check both exact IDs and reject missing or changed profiles.
- [Boot a verified copy without DNS](docs/m5.md#boot-a-verified-copy-without-dns). Compare fresh decisions with both devices’ current status and history.
- [Interrupt a SQLite restore](docs/m5.md#schema-and-copy-failures). Reject changed schema definitions and leftover journal files, then retry without overwriting an existing database.
- [Check the AuthTrace counter](docs/m5.md#authtrace-ids-after-restore) before restoring a backup. Verify that a new session cannot reuse a retired trace ID.
- [Measure Linux daemon memory](docs/m5.md#native-authentication-measurements) during 17 serial and eight overlapping authentications. Inspect the raw samples and any decreases in the reported high-water mark.
- [Connect a read-only MCP client](docs/m6.md) to a separate viewer process. Use the management channel for current policy reads and changes. A reader outage leaves authentication running. After viewer token rotation, check the backup against the current viewer credential before restoring. Verify that the old token is denied after restart.
- [Test pending searches](docs/m6.md#pending-searches-during-session-reuse) when a viewer loses access or a new device takes over a session ID.

## Try it locally

With Git and rustup installed, run these commands from a shell with a Rust build environment. The repository pins the [toolchain](rust-toolchain.toml). If you are reading a test branch, switch to that branch after `cd radix` and before building.

```sh
git clone https://github.com/talkincode/radix.git
cd radix
cargo run --locked --bin radix-server -- --self-check
```

The self-check runs offline after the build. To start a loopback server or test with FreeRADIUS, follow the [quickstart](docs/getting-started.md).

## Documentation

| If you want to… | Start here |
| --- | --- |
| Configure listeners, register a NAS or upgrade SQLite | [Lab deployment](docs/deployment.md) |
| Understand packet handling and reproduce the tests | [M0 behavior and verification](docs/m0.md) |
| Review trust boundaries and identity | [Architecture](docs/architecture.md) · [IPv6 and dual stack](docs/ipv6.md) |
| Check EAP-TLS behavior and limits | [M1 verification](docs/m1.md) · [Post-quantum migration](docs/post-quantum.md) |
| Test RadSec, VLAN assignment and accounting | [M2 verification](docs/m2.md) |
| Test HTTPS issuance and rotate client CAs | [M3 enrollment](docs/enrollment.md) |
| Verify revocation, permissions and recovery | [M3 local revocation](docs/m3.md) |
| Inspect authorization history and manage VLAN policy | [M4 management and diagnostics](docs/m4.md) |
| Rehearse upgrades, backup recovery and container startup | [M5 deployment](docs/m5.md) |
| Limit MCP access and test an outage | [M6 optional operations](docs/m6.md) |
| Plan a hardware trial | [RouterOS pilot](docs/routeros.md) · [Acceptance criteria](docs/roadmap.md#acceptance-scenarios) |
| Contribute or report a concern | [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) |

English is the authoritative documentation language. The [Chinese guides](README.zh-CN.md) cover setup and deployment.

Before committing, install Python 3 and Gitleaks and run `python3 scripts/check_public.py install` once per clone. Follow the [local publication checks](CONTRIBUTING.md#local-publication-checks).

## Protocols and RouterOS manuals

These references cover current and planned features. Check the [acceptance matrix](docs/roadmap.md#acceptance-matrix) for implementation and hardware test results.

| Topic | Official references |
| --- | --- |
| RADIUS | [Authentication (RFC 2865)](https://www.rfc-editor.org/info/rfc2865/) · [Accounting (RFC 2866)](https://www.rfc-editor.org/info/rfc2866/) · [Disconnect and CoA (RFC 5176)](https://www.rfc-editor.org/info/rfc5176/) |
| 802.1X | [EAP over RADIUS (RFC 3579)](https://www.rfc-editor.org/info/rfc3579/) · [VLAN assignment (RFC 3580)](https://www.rfc-editor.org/info/rfc3580/) · [EAP-TLS 1.3 (RFC 9190)](https://www.rfc-editor.org/info/rfc9190/) |
| IPv6 | [RADIUS and IPv6 (RFC 3162)](https://www.rfc-editor.org/info/rfc3162/) · [IPv6 access attributes (RFC 6911)](https://www.rfc-editor.org/info/rfc6911/) |
| TLS | [RadSec (RFC 6614)](https://www.rfc-editor.org/info/rfc6614/) · [Hybrid key exchange (RFC 10024)](https://www.rfc-editor.org/info/rfc10024/) |
| MikroTik RouterOS | [RADIUS and RadSec](https://manual.mikrotik.com/docs/authentication-authorization-accounting/radius/) · [Wired 802.1X](https://manual.mikrotik.com/docs/cli-reference/interface/dot1x/server/) · [WiFi security](https://manual.mikrotik.com/docs/cli-reference/interface/wifi/security/) |

## License

Choose either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
