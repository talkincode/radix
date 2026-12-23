# Glossary and Concepts

Key terms used across Radix Core (`radix`) and Radix Enterprise Edition (`radix-ee`).

## Identity and Credentials

- **Enrollment**: The binding of a person (`user_id`), a device (`device_id`), an issuing CA (`issuer_id`), an unsigned big-endian certificate serial (`serial`), and an immutable SHA-256 leaf DER fingerprint (`certificate_fingerprints`).
- **Outer Identity**: The unencrypted EAP-Identity string sent by a supplicant before TLS completes (often `anonymous`). Radix treats outer identities as observations only—never as authorization keys.
- **Issuer Rotation (`A13`)**: Replacing an online issuing intermediate CA without transferring device ownership or merging equal serial numbers across different issuers.
- **Recovery Re-enrollment**: Explicit, administrator-authorized one-time invitation (`--allow-expired`) permitting a device whose prior certificates are strictly expired and unrevoked to obtain a replacement credential without mTLS.
- **Self-Service Ticket**: A one-time enrollment invitation with `csr_hash = NULL` until redeemed once by an owner browser generating an ECDSA P-256 key locally via WebCrypto.

## Network and Session Concepts

- **NAS (Network Access Server)**: A switch, access point, or router (such as MikroTik RouterOS v7) enforcing 802.1X admission and sending RADIUS/UDP or RadSec requests.
- **Typed Endpoint**: An explicit IPv4 or IPv6 address (with optional scope/port) stored in `nas_endpoints`. One NAS may have multiple source and control endpoints across both families.
- **RadSec**: RADIUS over mutually authenticated TLS/TCP (typically port 2083). Radix maps each RadSec peer by its pinned client certificate fingerprint (`radsec_fingerprint`).
- **Grant**: An opaque 128-bit hexadecimal identifier created atomically with an `Access-Accept` trace and returned in the RADIUS `Class` attribute. Grants correlate accounting events and prevent late `Stop` packets from closing newer sessions.
- **Accounting Binding**: The exact link connecting a `grant_id`, `nas_id`, and `acct_session_id`. Once closed, late reports cannot reopen it.
- **Address Rotation (`A10`)**: Changing temporary IPv6 addresses (SLAAC/privacy addresses) under the same active grant and `Class` without splitting ownership or merging unrelated sessions.
- **Accounting Selectors**: Extra NAS-observed attributes (`NAS-Port`, `NAS-Port-Id`, `Calling-Station-Id`, `User-Name`) required by certain switches (including RouterOS v7 wired 802.1X) so a `Disconnect-Request` removes only the targeted session.

## Policy and Multi-Branch Concepts

- **Device Policy (`device_policies`)**: The default VLAN (`1..=4094`) and monotonic `policy_version` for a device on non-overridden NAS devices.
- **Per-NAS Policy Override (`nas_device_policies`)**: Optional Schema v17 rule overriding `(nas_id, device_id) -> vlan_id` when a device roams to a branch NAS with different local VLAN numbering. Falls back to `device_policies` when absent.
- **Hub Node**: A headquarters or regional `radix-ee` instance that owns the online issuing CA, receives directory events, serves local switches and tunneled thin branches, and signs fleet bundles.
- **Autonomous Branch**: A branch site running its own `radix-ee` binary and local SQLite database with no CA private keys, able to authenticate already-synced roaming devices during WAN outages.
- **Thin Branch**: A small branch with only a router/switch (no local Radix) connecting over a site-to-site encrypted tunnel (WireGuard/IPsec) to a Hub node.
- **Keyless Fleet Bundle (`E07`)**: An Ed25519-signed snapshot carrying public-key user/device/certificate/fingerprint/revocation state from the Hub to autonomous branches. Excludes private keys, invitations, issuance receipts, and raw `contact` PII.
- **Monotonic Tombstone**: A permanent state transition (revoked certificate, disabled user/device) that cannot be reversed by stale snapshots, replayed events, or database restore shortcuts.

## Security, Observability, and Operations

- **AuthTrace**: A redacted record in `auth_traces` capturing `nas_id`, address family, transport, negotiated TLS version/group, policy mode, decision, and session token digest—never raw secrets or passwords.
- **Enforcement Observation**: One of four independent post-revocation facts stored in `enforcement_observations`: `disconnect_reply` (`ack`/`nak`/`timeout`), `nas_session_removal` (`removed`/`still_present`), `endpoint_ipv4_probe` (`blocked`/`reachable`), and `endpoint_ipv6_probe` (`blocked`/`reachable`). Missing facts are reported as `unknown`.
- **Hybrid Key Exchange (`A12`)**: TLS 1.3 key exchange combining classical `X25519` and post-quantum `ML-KEM-768` (`X25519MLKEM768`). Each service supports `preferred`, `required`, or `disabled`.
- **HA Fence (`E03`)**: A fail-closed startup and promotion guard (`ha-fence-check` / `RADIX_EE_FENCE_MANIFEST`) verifying replica schema version, revocation count/digest, external event count/digest, and TLS approval version before binding listeners.
- **Site Reconciliation (`site-fleet-reconcile`)**: Read-only hub aggregation comparing autonomous branch checkpoint reports and thin branches against the live hub watermark, surfacing `in_sync`, `stale_watermark`, `stale_report`, `unknown`, or `thin_via_hub`.
