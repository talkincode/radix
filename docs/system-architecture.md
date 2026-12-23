# System Architecture

Radix is a self-hosted enterprise network admission and revocation system built as a single Rust binary backed by local SQLite storage. It authenticates devices by X.509 certificates over EAP-TLS, enforces VLAN segmentation and durable revocation on IPv4-only, IPv6-only, and dual-stack networks, and scales to multi-branch enterprises through a public Core (`radix`) and an enterprise edition (`radix-ee`).

## Design Principles

1. **Local autonomy first**: Enrollment validation, authentication, authorization, revocation, and audit live in one process and one WAL-mode SQLite database (`PRAGMA foreign_keys = ON`, `PRAGMA synchronous = FULL`). Directory, AI, or commercial license outages never block basic admission or broaden access.
2. **Certificate identity only**: Never infer device ownership from outer EAP usernames, MAC addresses, or a single IP address.
3. **IPv4, IPv6, and dual stack as core capabilities**: Every network feature supports IPv4-only, IPv6-only, and dual-stack deployments without commercial gating or IPv4 fallback.
4. **Honest enforcement evidence**: Server authorization decisions, dynamic authorization replies (`Disconnect-ACK`/`NAK`), NAS session removal, and endpoint IPv4/IPv6 traffic probes are recorded independently. Missing observations remain `unknown`.
5. **Post-quantum ready TLS**: EAP-TLS, RadSec, enrollment HTTPS, and management HTTPS default to hybrid TLS 1.3 key exchange (`X25519MLKEM768`) with per-service `preferred`, `required`, or `disabled` modes.

## Component Layout

```mermaid
flowchart TB
    subgraph Core["radix (Public Core Workspace)"]
        Policy["radix-policy: pure authorize() decision boundary"]
        Radius["radix-radius: RADIUS/UDP, EAP, MPPE & Disconnect codec"]
        Store["radix-store: SQLite WAL v17, grants, accounting, audit & sync primitives"]
        Server["radix-server: CLI, UDP/RadSec listeners, EAP-TLS, HTTPS & console"]
    end

    subgraph EE["radix-ee (Enterprise Edition)"]
        Ext["CliExtension hook (no fork of protocol stack)"]
        E01["E01: directory-apply / batch / profile-sync"]
        E02["E02: managed-invite"]
        E03["E03: ha-fence-check & startup guard"]
        E04["E04: site-policy-verify / apply / reconcile"]
        E05["E05: compliance-export & site-fleet-reconcile"]
        E06["E06: offline Ed25519 license gate"]
        E07["E07: fleet-bundle-export / verify / import"]
    end

    Server --> Policy
    Server --> Radius
    Server --> Store
    Ext --> Server
    Ext --> Store
```

| Crate / Layer | Responsibility |
| --- | --- |
| `radix-policy` | Pure, dependency-free policy evaluation mapping a verified `(issuer_id, serial)` and live enrollment snapshot to a VLAN (`1..=4094`) or explicit denial reason. |
| `radix-radius` | Packet decoding/encoding, integrity signatures (`Message-Authenticator`, `Response-Authenticator`), EAP fragmentation helpers, MPPE key delivery, and Disconnect/CoA verification. |
| `radix-store` | Schema v1–v17 SQLite migrations, atomic grants, accounting bindings, session address history, immutable revocations and enforcement observations, operator RBAC/Passkeys, per-NAS roaming VLAN overrides (`nas_device_policies`), NAS-scoped audit search, and keyless fleet sync primitives. |
| `radix-server` | Shared CLI entry point with `CliExtension` hook, dual-stack UDP and RadSec listeners, EAP-TLS engine, enrollment HTTPS, management HTTPS, browser console, multi-NAS `Disconnect` routing, local admin/maintenance CLIs, and read-only MCP stdio adapter. |
| `radix-ee` | Pins an exact full commit SHA of `talkincode/radix` and adds enterprise subcommands (`E01–E07`) without duplicating protocol or admission code. |

## Hybrid Multi-Branch Topology

Radix supports a hybrid enterprise topology where large sites operate autonomously and small branches connect over encrypted site-to-site tunnels (WireGuard/IPsec managed by routers/network tooling):

```mermaid
flowchart TB
    subgraph HQ["HQ Hub (radix-ee + Enrollment CA)"]
        IdP["Directory (SCIM / LDAP)"]
        CA["Issuing Intermediate CA"]
        HubEE["HQ radix-ee (Hub Store v17)"]
        IdP -->|"E01 disable/profile events"| HubEE
        CA -->|"M3 HTTPS enrollment"| HubEE
    end

    subgraph Auto["Autonomous Branch (site-sh)"]
        BranchEE["Branch radix-ee (No CA private key)"]
        BranchNAS["Branch Switch / AP"]
        HubEE ==>|"E07 Ed25519-signed keyless fleet bundle"| BranchEE
        BranchNAS <-->|"Local RADIUS/UDP or RadSec"| BranchEE
    end

    subgraph Thin["Thin Branches (branch-sz / branch-cd)"]
        ThinA["RouterOS Branch A"]
        ThinB["RouterOS Branch B"]
        ThinA <-->|"Site-to-site tunnel: RADIUS/UDP + 3799 Disconnect"| HubEE
        ThinB <-->|"Site-to-site tunnel: RADIUS/UDP + 3799 Disconnect"| HubEE
    end
```

- **HQ / Regional Hub**: Terminates local switches and multiple tunneled thin branches. Uses Schema v17 `nas_device_policies` for per-NAS roaming VLAN overrides, `[[udp_disconnect]]` / `[[radsec_disconnect]]` arrays for per-branch reverse disconnects, and `audit-search --nas ID` to isolate overlapping branch IPv4 space.
- **Autonomous Branches**: Hold no CA private keys, no enrollment invitations, and no raw contact PII. Receive Ed25519-signed keyless `FleetBundle` snapshots via `E07` (`fleet-bundle-export` / `verify` / `import`) with monotonic tombstones so stale replays can never re-enable disabled users or revoked certificates.
- **Thin Branches**: Have no local Radix instance. Connect over dual-stack WireGuard/IPsec tunnels with static tunnel endpoint IPs and `require_accounting_selectors = true` for exact wired RouterOS v7 `Disconnect-ACK` removal. During a WAN outage, thin branches fail closed (no MAC bypass fallback).

## Storage Schema Highlights (v17)

| Table / View | Purpose |
| --- | --- |
| `nas_devices` / `nas_endpoints` | Registered NAS identities and typed multi-family source/control endpoints. |
| `users` / `user_profiles` | Person identities, status (`active`/`disabled`), owner kind (`employee`/`guest`/`contractor`/`service`), department, optional expiry (`expires_at`). |
| `devices` / `device_profiles` | Device ownership binding and optional display metadata. |
| `certificates` / `certificate_fingerprints` | Immutable `(issuer_id, serial)` bindings and SHA-256 leaf DER fingerprints. |
| `certificate_revocations` / `revocation_outbox` | Append-only revocation tombstones and pending enforcement queue. |
| `device_policies` / `policy_history` | Default per-device VLAN and monotonic revision history. |
| `nas_device_policies` / `nas_policy_history` | Optional Schema v17 per-`(nas_id, device_id)` roaming VLAN overrides and immutable history. |
| `grants` / `accounting_bindings` / `session_addresses` | Opaque grant IDs (`Class`), exact `(nas_id, acct_session_id)` ownership bindings, and multi-family address/prefix history. |
| `auth_traces` | Redacted authentication, accounting, TLS version/group, and transport observations. |
| `enforcement_observations` | Structured, append-only `disconnect_reply`, `nas_session_removal`, `endpoint_ipv4_probe`, and `endpoint_ipv6_probe` records. |
| `external_events` | Idempotent, ordered ledger for `E01` directory offboarding events. |
| `tls_approvals` | Append-only local approval digests for TLS mode and issuer rotation changes. |
| `local_operators` / `browser_operators` / `operator_passkeys` | Role/capability-scoped API tokens, managed console accounts, and WebAuthn Passkeys. |
