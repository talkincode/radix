# Radix roadmap

[Default behavior](m0.md) · [Certificate authentication](m1.md) · [Networks and sessions](m2.md) · [Enrollment and renewal](enrollment.md) · [Local revocation](m3.md) · [Management](m4.md) · [Recovery](m5.md) · [Optional operations](m6.md) · [Milestones](#milestones) · [Acceptance scenarios](#acceptance-scenarios) · [A01–A13 evidence](evidence.md) · [Acceptance matrix](#acceptance-matrix)

Radix targets self-hosted enterprise networks. Employees should be able to use device certificates on wired and wireless networks. Administrators should be able to explain each decision and verify exactly which device lost access. The first pilot targets wired MikroTik RouterOS v7 ports.

## Design goals

One Rust binary and local storage should handle enrollment, authentication, authorization, revocation and diagnostics. Local policy must survive directory, AI and optional extension outages. Prioritize correct authorization and durable revocation, then recovery, explainability, user experience and resource use.

The first public release requires independent [IPv4-only, IPv6-only and dual-stack deployments](ipv6.md). M0 establishes the data model. Hardware testing starts in M2. A08–A11 remain open.

The first public release also requires [hybrid TLS 1.3 key exchange and issuer rotation](post-quantum.md) in the public core. Prefer hybrid key exchange by default and let administrators require it per service. Post-quantum certificate signatures remain a later interoperability goal. A12–A13 remain open.

## Current capabilities

The default UDP service rejects authentication and records accounting observations. Certificate authentication, RadSec, enrollment, remote management and optional tools require explicit configuration. Check the [workspace](../Cargo.toml) version with `cargo run --locked --bin radix-server -- --version`.

| Stage | Verified scope |
| --- | --- |
| [M0](m0.md) and [M1](m1.md) | [Linux CI](https://github.com/talkincode/radix/actions/runs/50471775014) passed signed UDP replies, EAP-TLS on all three stacks and IPv4 supplicant tests on TLS 1.2 and 1.3. |
| [M2](m2.md) | [Linux CI](https://github.com/talkincode/radix/actions/runs/50474981793) verified VLANs, UDP and RadSec accounting and X25519MLKEM768 on both TLS layers. |
| [M3](m3.md) | [Linux CI](https://github.com/talkincode/radix/actions/runs/50490200144) passed [HTTPS enrollment and renewal](enrollment.md), issuer rotation and local device revocation. |
| [M4](m4.md) | [Linux CI](https://github.com/talkincode/radix/actions/runs/50494368441) passed current policy reads, redacted searches and versioned VLAN changes over mutual TLS. |
| [M5](m5.md) | [Linux CI](https://github.com/talkincode/radix/actions/runs/50494368441) passed independent recovery, overlapping EAP sessions and non-root Docker tests on amd64 and arm64. |
| [M6](m6.md) | [Linux CI](https://github.com/talkincode/radix/actions/runs/50494368441) passed [read-only MCP checks](../tests/operations.py), separate administrator actions and recovery from process and storage outages. |

[Linux CI](https://github.com/talkincode/radix/actions/runs/50494779056) passed paired synthetic UDP Disconnect checks and isolated loopback DNS. The [Linux hybrid job](https://github.com/talkincode/radix/actions/runs/50497308918/job/155812715050) passed [synthetic RadSec control](m3.md#synthetic-disconnect-evidence) and [system DNS across namespaces](ipv6.md#isolated-system-resolver). [Linux CI](https://github.com/talkincode/radix/actions/runs/50497787459) also verified local TLS approval, restart and issuer rollback on all three stacks. Hardware admission, isolation and live enforcement remain open.

## Boundaries

- Never infer certificate ownership from an outer username, MAC address or single IP. A protocol acknowledgment cannot prove connectivity or disconnection.
- External models, commercial licenses and remote directories must never decide individual requests in real time.
- Accounting supports session tracking and audit. Carrier plans, payments and broadband billing are out of scope.
- The public core must build and run independently of private repositories, commercial keys and paid services.

## Milestones

Scenarios span milestones. Repeat relevant checks as new capabilities land.

| Milestone | Observable outcome | Checks |
| --- | --- | --- |
| M0 Protocol foundation | Reproducible builds, version checks, valid, malformed and repeated packet handling, multiple NAS endpoints and session addresses | Self-check and foundations for A02, A08, A10 |
| [M1 Certificate authentication](m1.md) | Authenticate a real EAP-TLS client by verified certificate identity. Exercise classical and hybrid handshakes with fragmentation | A01, A02, A12 |
| [M2 Networks and sessions](m2.md) | Verify RADIUS, RadSec and accounting over both families. Test RadSec negotiation independently of EAP. Apply VLAN policy and retain ownership through address rotation | A03, A05, A08–A10, A12 |
| [M3 Enrollment and revocation](m3.md) | Enroll off-network over IPv6-only HTTPS. Rotate issuers and renew credentials. Revoke one device and verify live enforcement over both families | A01, A04, A06–A08, A11–A13 |
| [M4 Management and diagnostics](m4.md) | Administer over IPv6-only HTTPS, search redacted AuthTrace by address or prefix, inspect negotiated groups and roll back policy | A03, A04, A06, A08, A10, A12 |
| [M5 Deployment and recovery](m5.md) | Test external Linux, the target router container and wireless separately. Record hardware, version, family and TLS interoperability | A05–A13 |
| [M6 Optional operations](m6.md) | Control AI, MCP and extension access. Local decisions remain stable during outages | A04, A06, A07, A12 for TLS endpoints, redaction and approval |

## Acceptance scenarios

The first pilot uses two devices. Revoke A while B remains connected throughout. Collect server decisions, NAS observations and endpoint results separately. Distinguish wireless roaming cache hits from full reauthentication.

| ID | Minimum passing result |
| --- | --- |
| A01 Certificates | Admit a valid enrolled certificate. Give separate rejection reasons for untrusted, expired, revoked, unregistered and mismatched credentials. |
| A02 Interoperability | Test fragmentation, key handling, packet loss and retransmission separately with TLS 1.2 and 1.3. Duplicates create no extra grants. Retries after errors and timeouts are safe. |
| A03 Ownership | Two devices share an anonymous outer identity and receive distinct certificate-based decisions. Identical session IDs on two NAS devices stay separate. Duplicate Start and late Stop events leave newer sessions intact. |
| A04 Revocation recovery | Interrupt execution between commit, publication and enforcement. After restart A remains denied and B works. Failed writes never report success. Ambiguous ownership never triggers a disconnect. |
| A05 Connectivity | On hardware, verify A on VLAN 10 and B on VLAN 20. Check ports, addresses, access to authorized resources and isolation. |
| A06 Live enforcement | Record revocation, disconnect acknowledgment, removal of the NAS session and loss of endpoint traffic separately. Mark missing evidence unknown. A fails full reauthentication and B stays connected. |
| A07 Bootstrap and rollback | Enroll off the protected network. During an outage keep unauthorized devices out. Recover via independent management while retaining effective revocations. |
| A08 IPv6 only | Without IPv4 fallback, verify management, enrollment, renewal, authentication and accounting over both RADIUS/UDP and RadSec. Record IPv6 dynamic authorization per transport. |
| A09 Dual-stack isolation | Verify both VLAN assignments. Force IPv4 and IPv6 separately. Each device reaches authorized resources and neither can cross policy boundaries. |
| A10 Address rotation | Multiple changing IPv6 addresses retain one device's grant. Reuse and late accounting events never merge sessions or disconnect another device. |
| A11 Dual-stack revocation | A fails full reauthentication. After enforcement both existing and new IPv4 and IPv6 traffic lose protected access. B retains both. Missing evidence means unknown. |
| A12 TLS negotiation | Verify the [three modes](post-quantum.md#key-exchange-policy) per service and stack. Record the actual group. Enforce hybrid-only policy on fresh and reused connections. Recover after invalid changes without weakening policy. |
| A13 Issuer rotation | Renew under a replacement issuer without transferring ownership. Distinguish equal serials under different issuers. Retire and restore trust without restoring revoked access. |

## Acceptance matrix

All five requirements are mandatory.

1. Cover every top-level capability with at least one successful end-to-end test.
2. Exercise at least one failure path for each high-risk capability.
3. Test at least two roles for permission checks, such as authorized and unauthorized callers.
4. Verify recovery or rollback after a failure for every state-changing operation.
5. Add the corresponding end-to-end test and matrix entry in the same change as each new top-level capability.

Each row defines the required behavior. A gap leaves all applicable checks outstanding. Scenario IDs identify requirements. Record the actual test, run or sanitized field evidence separately.

| Capability | Stage | Risk | Permissions | Writes | Successful E2E | Failure path | Roles | Recovery or rollback | Evidence |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Version and offline check | M0 | Low | No | No | Report version and pass self-check | Invalid flags never start listeners | N/A | Read only | [CLI](../crates/radix-server/tests/cli.rs) |
| Configuration and NAS snapshot | M0.1, M0.6 | High | Yes | Yes | Start and stop on signal | Port conflict or ambiguous source | Registered, disabled, unknown | Free port and restart | [UDP process](../tests/m0.py), [TCP conflict](../tests/radsec.py), [CLI](../crates/radix-server/tests/cli.rs) |
| UDP and integrity | M0.2–M0.4 | High | Yes | Yes | Signed rejection and accounting acknowledgment on each stack | Drop bad signatures, wrong ports and malformed attributes | Valid vs invalid sender | Replay response and distinguish fresh requests with reused IDs | [Process and radclient](../tests/m0.py), partial A02, A08 |
| Storage and AuthTrace | M0–M4 | High | Yes | Yes | Upgrade v1 through v8 and record redacted decisions | No acknowledgment or grant on write failure | Verified NAS vs unknown sender, admin vs viewer | Roll back migration and retry writes | [Storage](../crates/radix-store/src/tests.rs), [M0](../tests/m0.py), [M1 handler](m1.md#evidence-and-gaps), A10 model |
| RadSec | M2 lab | High | Yes | Yes | Carry EAP and accounting on one mutually authenticated stream | Refuse a wrong pin, CA, server name or invalid frame | Registered vs unregistered NAS | Reconnect with valid credentials after rejection | [TLS stream tests](../tests/radsec.py), [evidence](m2.md#evidence-and-gaps). Gap hardware A08, A12 |
| Transport and administration | M4 lab | High | Yes | Yes | Authenticate, account and administer on all three stacks | Block invalid endpoints or certificates | Known vs unknown NAS, admin vs viewer | Restore endpoint and retry | [HTTPS management](../tests/management.py), [TCP listeners](../crates/radix-server/src/config.rs), [isolated single-stack tests](../tests/single_stack.py). Gap off-host DNS, dynamic authorization and hardware A08, A09 |
| Single-stack lab DNS | M3, M4 lab | High | No | No | Resolve A or AAAA and complete enrollment, renewal and management | Reject absent or wrong-family answers without a second query | Fixture only, HTTPS roles unchanged | Restore the record and retry with certificate name checks | [DNS peer](../tests/lab_dns.py), [namespace tests](../tests/single_stack.py). Partial A08. External resolver and routing still open |
| System resolver across namespaces | M3, M4 lab | High | Yes | Yes | Enroll, renew and change VLAN over HTTPS on each single-stack link | Missing or wrong-family answers block writes | Admin vs viewer and unauthenticated client | Restore DNS, retry issuance and roll back VLAN | [Linux runner](../tests/isolated-resolver.sh), [HTTPS clients](../tests/resolver.py). Partial A08, [Linux hybrid job](https://github.com/talkincode/radix/actions/runs/50497308918/job/155812715050). Gap off-host DNS and routing |
| Certificate admission | M1 lab | High | Yes | Yes | Authenticate enrolled client and verify delivered keys | Reject untrusted, mismatched and revoked certificates | Enrolled vs unknown | Retry after timeout or failed commit, suppress revoked replays | [A01/A02 handler](../tests/m1.py), [wire vectors](../crates/radix-radius/tests/eap.rs). [UDP and supplicant](m1.md#evidence-and-gaps). Gap hardware A08 |
| TLS key exchange policy | M1 EAP-TLS, M2 RadSec, M3–M4 HTTPS | High | Yes | Yes | Negotiate hybrid on each service and verify the group | Reject classical-only peer in required mode | Admin vs read-only operator | Reject invalid change, restore valid policy and reconnect | [EAP-TLS modes](m1.md#evidence-and-gaps), [RadSec modes](m2.md#evidence-and-gaps), [enrollment modes](enrollment.md#evidence-and-gaps), [management modes](m4.md#evidence-and-gaps). Gap hardware A02, A08, A12 |
| Local TLS review and approval | M3, M4, M5 lab | High | Yes | Yes | Review the loaded policy, approve a digest and restart under a new RadSec mode or issuer | Deny stale revisions, unapproved file changes, missing approvals and incomplete writes | Enabled admin vs viewer, disabled or unknown operator | Roll back audit failures and restore an earlier policy as a fresh revision while A stays revoked and B works | [CLI and restart](../tests/tls_approval.py), [approval transactions](../crates/radix-store/src/tls_approval.rs), [migration](../crates/radix-store/src/tests.rs). Stale backup refused by harness before managed restore. Partial A04, A07, A08, A12, A13. Gap field rotation and hardware |
| Issuer rotation | M3 lab | High | Yes | Yes | Renew under a second issuer, separate equal serials | Reject retired or duplicate issuer | Approved owner vs wrong device, host controls trust files | Retry after rollback, restore old trust without restoring revoked credentials | [Rotation](../tests/m3.py), [renewal](../tests/enrollment.py). [Approval checks](../tests/tls_approval.py). Gap field trials A01, A04, A07, A13 |
| Policy and dynamic VLAN | M2 lab | High | Yes | Yes | Return VLANs 10 and 20 and reach assigned networks | Deny unmatched policy | Different groups | Roll back policy and retain revocations | [Signed VLANs](../tests/m1.py), [policy rollback](../tests/m2.py). Gap hardware A05, A09 |
| Accounting and ownership | M2 lab | High | Yes | Yes | Match accounting to a grant | Avoid conflicting bindings | Registered vs unknown NAS | Retransmit without duplicate sessions | [Session ownership](../tests/m2.py), [restart and rollback](m2.md#evidence-and-gaps). Partial A03, A08, A10. Gap hardware and enforcement A11 |
| Device invitations | M3 lab | High | Yes | Yes | Bind the approved CSR digest to an existing device | Deny a viewer or disabled administrator | Admin vs viewer | Roll back failed insert and retry | [CLI and redemption](../tests/enrollment.py), [transaction tests](../crates/radix-store/src/enrollment.rs). Gap off-network delivery A07 |
| Enrollment and renewal | M3 lab | High | Yes | Yes | Issue over HTTPS and use both credentials with EAP-TLS | Reject expired invitations, invalid CSR and revoked credentials | Owner vs other device | Roll back receipt failure and recover identical DER after restart | [HTTPS E2E](../tests/enrollment.py), [evidence](enrollment.md#evidence-and-gaps). Gap off-network and hardware A01, A07, A08, A12 |
| Local device revocation | M3 lab | High | Yes | Yes | Revoke A across credentials and preserve B | Deny a viewer before device lookup, abort on partial writes | Admin vs viewer and disabled admin | Retry after failed outbox insert, suppress stale acceptance and restart after SIGKILL | [CLI E2E](../tests/m3.py), [store](../crates/radix-store/src/revocation.rs), [partial A04, A06, A11](m3.md#evidence-and-gaps) |
| Revoked session recheck | M3 lab | High | Yes | Yes | Match the exact device, NAS, grant and session against a separate inventory | Refuse ambiguity, stale replies, reassignment and late events | Enabled admin vs viewer, disabled and demoted admin | Restart after interruption, observe again after lost replies and preserve B | [Synthetic peer](../tests/enforcement.py), [snapshot checks](../crates/radix-store/src/enforcement.rs). Partial A03, A04, A06, A08, A10, A11. No hardware evidence |
| Synthetic UDP Disconnect verification | M3 lab | High | Yes | No | Verify a signed pair and distinguish ACK from NAK after the independent owner check | Reject altered, mismatched, truncated and stale evidence | Admin only at both checks, reject viewer and demoted admin | Leave outcome unknown on lost reply and observe again | [Synthetic wire peer](../tests/lab_disconnect.py), [verifier](../crates/radix-radius/src/integrity/disconnect.rs), [E2E](../tests/enforcement.py). Partial A04, A06, A08, A10, A11. Gap real NAS control |
| Synthetic RadSec Disconnect verification | M3 lab | High | Yes | No | Verify reverse Disconnect between two accounting updates on one mutual TLS stream | Reject untrusted or unpinned peers and wrong transport evidence | Admin vs viewer and demoted admin | Recheck after lost replies and preserve B through reassignment | [Paired stream](../tests/lab_radsec.py), [E2E](../tests/enforcement.py). Partial A04, A06, A08, A10, A11. Gap real NAS control and endpoint traffic |
| Virtual VLAN isolation and removal | M2, M3 lab | High | Yes | Yes | Check both families through signed VLAN assignment, synthetic ACK and independent port removal | Block unassigned and cross-VLAN traffic, fail on missing observations | Admin vs viewer, A vs B | Retry as admin after denial, recover from a failed address update, keep B connected and discard the bridge on exit | [Linux bridge](../tests/isolated-vlans.sh), [NAS](../tests/vlan_lab.py), [traffic checks](../tests/vlan_probes.py), [bridge run before address rotation](https://github.com/talkincode/radix/actions/runs/50498581963/job/155816601751). Gap hardware A05, A06, A09, A10, A11 |
| Live disconnect | Planned | High | Yes | Yes | Act on selected device only | Mark NAS timeout unknown | Admin vs employee | Restart and retry without collateral disconnects | Gap A04, A06, A11 |
| Authorization and audit search | M4 lab | High | Yes | No | Find overlapping host and prefix history by trace | Reject malformed input and disabled callers | Admin and viewer vs unknown operator | Read only, repeat after restart | [CLI](../tests/diagnostics.py), [HTTPS](../tests/management.py). Partial A03, A06, A08, A10, A12. Gap NAS observations and endpoint access |
| Current policy by device | M4 lab | High | Yes | No | Query VLAN and revision before any grant and after rollback | Deny inactive or inconsistent devices, malformed requests and invalid credentials | Enabled viewer and admin vs disabled and unknown | Read the unchanged revision after failed writes, retry after repairing a conflict | [Management E2E](../tests/management.py), [policy checks](../crates/radix-store/src/policy.rs). Partial A03, A04, A08, A12. Applied VLANs require A05, A09 |
| Policy changes and rollback | M4 lab | High | Yes | Yes | Change VLAN and restore an earlier version with a fresh revision | Reject stale versions and in-flight grants under the old policy | Enabled admin vs viewer and disabled admin | Retry both operations after failed audit commits, preserve revocations | [Management E2E](../tests/management.py), [history migration](../crates/radix-store/src/tests.rs), [policy transactions](../crates/radix-store/src/policy.rs). Partial A03, A04, A06, A08. Gap live VLAN changes A09, A11 |
| Installation and recovery | M5 lab | High | Yes | Yes | Relocate the binary and upgrade populated v6 data | Roll back failed migration and reject invalid TLS configuration | Admin vs viewer | Recover a fresh copy from a checked backup, keep A denied and authorize B | [Recovery lab](../tests/recovery.py), [limitations](m5.md). Partial A04, A07, A08, A10, A11. Gap independent network and hardware |
| Local operator recovery during HTTPS outage | M5 lab | High | Yes | Yes | Revoke A offline and recover management before enrollment | Reject a stale backup using an independent test record, block invitation replay | CLI admin vs viewer, management admin vs unauthenticated client | Restore fresh copy, roll B back and recheck both devices | [Outage E2E](../tests/independent_recovery.py). Partial A04, A07, A08, A11. Gap off-host management and hardware |
| Separate management link | M3–M5 lab | High | Yes | Yes | Enroll and manage on independent single-stack links, authenticate over loopback | Refuse the wrong port, disabled link, unauthorized rollback and replayed invitation | Local operator, HTTPS admin vs viewer and missing client certificate | Revoke during outage, restart, restore B’s policy, reconnect enrollment and keep A denied | [Runner](../tests/isolated-recovery.sh), [clients](../tests/recovery_clients.py), [server](../tests/separate_recovery.py). Partial A04, A07, A08. Gap independent hosts |
| Linux container | M5 lab | High | Yes | Yes | Start a static binary with read-only root and persistent data | Reject invalid TOML and inaccessible storage | Writable data owner vs unrelated UID | Restore access, restart after SIGTERM and verify NAS history | [Container smoke test](../tests/container.py), [17 serial and eight overlapping exchanges](../tests/measure.py). Gap RouterOS, wireless, network enforcement and hardware A05–A13 |
| MCP diagnostics | M6 lab | High | Yes | No | Search with a dedicated viewer and redact NAS aliases | Reject excessive privileges, invalid frames and write tools | Enabled viewer vs admin, disabled and unknown operators | Reject queries while the database is unavailable, recover with a fresh copy and see revocation after restart | [MCP stdio E2E](../tests/operations.py), [protocol boundaries](../crates/radix-server/src/operations.rs). Local stdio only, A12 inapplicable |
| Independent approval and outage recovery | M6 lab | High | Yes | Yes | Admin changes policy on a separate authenticated channel | Kill the MCP process mid-authentication and reject viewer writes | Viewer vs admin | Keep A denied and authorize B while offline, retry failed policy writes | [Outage E2E](../tests/operations.py), [audit rollback](../tests/management.py). Partial A04, A06, A07. Gap external extensions, real enforcement and hardware |
