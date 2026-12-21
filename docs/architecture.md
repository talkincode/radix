# Architecture and design decisions

The first complete workflow starts with a new device requesting credentials and ends when an administrator can verify that revocation took effect. The [roadmap](roadmap.md) tracks delivery and the [M0 guide](m0.md) describes the default service. [M1](m1.md) adds optional certificate authentication.

## Current components

| Crate | Implements | Still planned |
| --- | --- | --- |
| [radix-radius](../crates/radix-radius/src/lib.rs) | Codec, request integrity, EAP attributes, signed challenges, key delivery and responses | Additional NAS dictionaries |
| [radix-policy](../crates/radix-policy/src/lib.rs) | Maps a verified credential and enrollment snapshot to a VLAN or denial reason | Policy publication |
| [radix-store](../crates/radix-store/src/lib.rs) | SQLite upgrades, registrations, enrollment checks, atomic grants, traces, accounting bindings, address observations, audited device revocation, read-only session rechecks, invitations, issuance receipts, read-only diagnostics, policy history, storage retention pruning and online backup checkpoints | Scheduled background jobs |
| [radix-server](../crates/radix-server/src/lib.rs) | CLI, dual-stack UDP and RadSec, NAS snapshot, retransmissions, EAP-TLS state, client validation, HTTPS certificate issuance, local administration CLI, retention pruning and backup/checkpoint verification CLI, management HTTPS and browser console, optional read-only MCP process | — |

## Address families and identity

The public core must work on IPv4 only, IPv6 only and dual stack. NAS transport, management, enrollment and endpoint traffic can each use different families. A single IP cannot identify a device or key a session. Apply the same policy to both families and collect separate evidence for isolation and disconnection.

Migration 002 converts legacy single-address registrations. See the [IPv6 design](ipv6.md) for `nas_endpoints` and `session_addresses`. Migration 004 adds per-transport evidence and [accounting bindings](m2.md#vlan-decisions-and-accounting). A closed binding prevents a late Start from reclaiming a session.

## TLS and credential lifecycle

M1 applies the [post-quantum migration plan](post-quantum.md) to EAP-TLS. M2 applies it to RadSec independently. The NAS certificate pin selects the transport identity. An EAP State cannot cross between UDP and RadSec. M3 selects the [enrollment HTTPS policy](enrollment.md) separately. M4 requires a separate operator CA and an enabled token for [management HTTPS](m4.md). Read-only searches use independent SQLite snapshots on bounded blocking workers. Policy changes and enrollment share the serialized writer with RADIUS. Key exchange remains separate from certificate signatures and authorization. A verified issuer ID and serial select an enrollment. An immutable leaf fingerprint must match before a grant can be issued. See [M1 limits](m1.md#what-the-server-checks).

## Admission flow

M1 implements steps 2–3. M2 adds step 4 and records both TLS layers. M3 implements step 1 for a pre-provisioned lab device. Off-network bootstrap and hardware evidence remain open.

1. **Enroll off the protected network.** Redeem a single-use invitation. Prefer device-held keys and a certificate signing request. Verify the person and device binding on the server. Separate the offline root from the online issuing intermediate CA. Clients verify server name and certificate purpose.
2. **Validate each exchange.** Check NAS identity, integrity, lengths and EAP state before advancing. Replay a challenge only while its State is current. Recheck grant validity before replaying an acceptance. In-flight duplicates must never advance state twice. Bound fragment storage and expire incomplete exchanges.
3. **Authenticate with EAP-TLS.** Validate the chain, purpose, validity period and revocation status. Initially disable session resumption. Look up the verified issuer and serial in local enrollment records. Treat outer usernames and MACs as observations only. Deny missing enrollment, conflicting state or unmatched policy.
4. **Bind the session.** Return an opaque grant ID in `Class` for accounting correlation. Store the NAS, certificate, policy version, VLAN and trace ID. Scope session IDs by NAS. Verify the grant before applying a late Stop. Never guess a disconnect target.
5. **Preserve evidence.** Distinguish the authorization decision, NAS acknowledgment and observed endpoint access. Label each observed, inferred or unknown. Future trace batching must keep raw secrets, passwords and unredacted packets out of logs.

## Revocation and failure handling

SQLite uses WAL, foreign keys and FULL synchronization on every writer. [Local device revocation](m3.md) authorizes the operator, disables one device and commits revocation, audit and pending enforcement together. Current authorization and replay consult SQLite directly. A future in-memory authorization cache must publish the committed version or block affected stale grants while rebuilding. Restore revocations before accepting requests after a restart.

The [synthetic control exercise](m3.md#recheck-a-revoked-session) uses a separate inventory and compares the owner again at removal. The driver has no control socket. A successful snapshot check grants no continuing permission to act.

Verify loss of live access separately. Failed enforcement can be retried. Never disconnect users in bulk by username. Use one consistent snapshot per decision. Directory, AI, operations platform and extension failures must never broaden access.

The opt-in [browser console](m4.md#browser-console) serves Rust-rendered HTML and embeds CSS and JavaScript in the binary. Managed accounts use a dedicated TLS listener for `/console/`. With origins-only configuration the same pages use the operator certificate and token on management HTTPS. Enrollment still handles device certificate issuance and renewal on a separate listener. Bounded readers and a serialized writer share the existing audited store operations. The machine API accepts the operator certificate and bearer token. Managed browser sessions carry an account identity and security revision. The store checks live authority in the read snapshot or write transaction. Host administrators keep a separate recovery path.

AI defaults to off. The [MCP adapter](m6.md) runs as a separate process on Unix. It uses `Store::viewer_audit_search` for each call. Only viewer credentials work here. The MCP client cannot submit policy writes. A trusted administrator reviews changes independently and applies them through management HTTPS.

## Builds and compatibility

Use a shared workspace version and toolchain. Public builds have no private dependencies. Downstream binaries call the `radix-server` library, pin a Git commit and verify compatibility. Schema v6 adds invitation and receipt tables. Downstream callers can use `Store::invite` and `Store::issue` with a trusted signing callback. Schema v7 adds policy history and a new upper bound for database readers. Downstream clients can call `Store::open_readonly` and `Store::audit_search` or use `Store::change_policy` for audited changes.

[Schema v8](../crates/radix-store/migrations/008_tls_approvals.sql) adds append-only TLS approvals. [Schema v9](../crates/radix-store/migrations/009_browser_operators.sql) adds local browser accounts, security revisions and public Passkey records. [Schema v10](../crates/radix-store/migrations/010_operator_access.sql) adds managed levels and grants. [Schema v11](../crates/radix-store/migrations/011_device_profiles.sql) adds optional device names and types and an index for time-filtered admission records. [Schema v12](../crates/radix-store/migrations/012_recovery_reenrollment.sql) adds explicit expired-certificate recovery re-enrollment tracking on invitations. Existing protocols, device IDs and account credentials retain their meaning. Upgrade every reader and writer together. The local CLI and read-only connections require v12. For an approved database use `Store::approved_tls`, compare the validated policy and pass that exact record to `Store::configure_with_tls`. The original `Store::configure` rejects databases with approvals. `Store::review_tls` and `Store::approve_tls` implement read and write permissions. See [activation and rollback](post-quantum.md#local-approval). Existing single-CA EAP configurations remain valid. Enrollment listeners are opt-in. A downstream operator command requires the current schema and never upgrades a database. Release tags follow the workspace version as `vX.Y.Z`. Add protocol, PKI and management components when they have runnable use cases.

The first deployment targets a separate Linux host. For amd64 and arm64, measure compressed and unpacked image sizes, idle memory and peak memory during authentication. Record hardware, versions, time from an empty directory to readiness and time from invitation to authorized access. Keep targets separate from measurements.

## Interoperability references

- [RFC 5080 `2.2.2](https://www.rfc-editor.org/rfc/rfc5080.html#section-2.2.2) and [RFC 9190 `5.6](https://www.rfc-editor.org/rfc/rfc9190.html#section-5.6)
- [ToughRADIUS external client tests](https://github.com/talkincode/toughradius/blob/c883d64f537d9e60460ecedfb69cc942aac812e0/test/integration/eap_external_acceptance_test.go#L109-L141) inform scenario selection. Record independent results for Radix.
